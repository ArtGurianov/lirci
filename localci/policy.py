"""Versioned policy and trusted candidate inputs for the offline pilot."""

from hashlib import file_digest
from pathlib import Path
import re
import subprocess
import tarfile

from .model import HEX256, SHA1, Refused, exact_plan_id
from .receipt import JOB, load_unique, private_dir, read_at
from .source import git, git_env, workflow_path

COMPAT_ADAPTER_PATH = re.compile(r"scripts/ci-local/[a-zA-Z0-9._-]{1,100}\.json")


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def fields(value, expected, reason):
    require(type(value) is dict and value.keys() == set(expected.split()), reason)


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def read_document(path):
    with private_dir(path.parent) as directory:
        return load_unique(read_at(directory, path.name, 64 * 1024))


def path_is_relative(value):
    return (matches(re.compile(r"[A-Za-z0-9._/-]{1,255}"), value)
            and all(part not in {"", ".", "..", ".git"} for part in value.split("/")))


def repository_id(provider, value):
    if provider in ("github", "gitlab"):
        return type(value) is int and value > 0
    return provider == "bitbucket" and matches(
        re.compile(r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}"), value)


def load_policy(path):
    policy = read_document(path)
    reason = "POLICY_SCHEMA"
    require(type(policy) is dict and type(policy.get("schema")) is int and policy["schema"] in {1, 2}, reason)
    expected = "schema repository workflow execution required_jobs protected_paths max_age_seconds"
    fields(policy, expected + (" resume" if policy["schema"] == 2 else "")
           + (" compat" if policy["schema"] == 2 and "compat" in policy else ""), reason)
    if "compat" in policy:
        compat = policy["compat"]
        fields(compat, "launcher adapter", "POLICY_COMPAT_SCHEMA")
        require(matches(SHA1, compat["launcher"]) and matches(COMPAT_ADAPTER_PATH, compat["adapter"]),
                "POLICY_COMPAT_SCHEMA")
    repo, workflow, runtime = (policy[key] for key in ("repository", "workflow", "execution"))
    fields(repo, "provider id target_branch", reason)
    fields(workflow, "path sha256 plan_sha256", reason)
    fields(runtime, "runner_sha256 backend_sha256", reason)
    require((repo["provider"] == "github" or policy["schema"] == 2)
            and repository_id(repo["provider"], repo["id"])
            and path_is_relative(repo["target_branch"]), reason)
    require(type(workflow["path"]) is str, reason)
    workflow_path(workflow["path"])
    require(all(matches(HEX256, value) for value in (workflow["sha256"], workflow["plan_sha256"],
            runtime["runner_sha256"], runtime["backend_sha256"])), reason)
    jobs = policy["required_jobs"]
    require(type(jobs) is list and jobs and all(matches(JOB, job) for job in jobs)
            and len(set(jobs)) == len(jobs), reason)
    paths = policy["protected_paths"]
    require(type(paths) is dict and paths and all(path_is_relative(name) and matches(HEX256, checksum)
            for name, checksum in paths.items()), reason)
    age = policy["max_age_seconds"]
    require(type(age) is int and 1 <= age <= 86_400, reason)
    if policy["schema"] == 2:
        resume = policy["resume"]
        reason = "POLICY_RESUME_SCHEMA"
        fields(resume, "max_depth max_bytes max_job_age_seconds inputs", reason)
        for key, upper in (("max_depth", 16), ("max_bytes", 64 * 1024 * 1024),
                           ("max_job_age_seconds", 86_400)):
            require(type(resume[key]) is int and 1 <= resume[key] <= upper, reason)
        inputs = resume["inputs"]
        require(type(inputs) is dict and all(matches(JOB, job) and type(pins) is list
                and all(type(name) is str and name in paths for name in pins)
                and len(set(pins)) == len(pins) for job, pins in inputs.items()), reason)
    return policy


def load_candidate(path, policy, now):
    candidate = read_document(path)
    reason = "CANDIDATE_SCHEMA"
    repo = policy["repository"]
    external = repo["provider"] != "github"
    expected = "schema repository_id target_branch pull_request head_sha base_sha observed_at"
    fields(candidate, expected + (" provider" if external else ""), reason)
    require(candidate.get("provider", "github") == repo["provider"], reason)
    require(type(candidate["schema"]) is int and candidate["schema"] == 1
            and repository_id(repo["provider"], candidate["repository_id"]) and type(candidate["pull_request"]) is int
            and candidate["pull_request"] > 0 and type(candidate["observed_at"]) is int
            and all(matches(SHA1, candidate[key]) for key in ("head_sha", "base_sha")), reason)
    require(candidate["repository_id"] == repo["id"] and candidate["target_branch"] == repo["target_branch"],
            "CANDIDATE_TARGET_MISMATCH")
    require(0 <= now - candidate["observed_at"] <= policy["max_age_seconds"], "STALE_CANDIDATE_SNAPSHOT")
    return {key: value for key, value in candidate.items() if key != "observed_at"}


def require_external_inputs(repo, *paths):
    top = subprocess.check_output(git(repo, "rev-parse", "--show-toplevel"), env=git_env(), timeout=15)
    root = Path(top.decode().rstrip("\n")).resolve()
    require(all(not path.resolve().is_relative_to(root) for path in paths), "TRUSTED_INPUT_INSIDE_CANDIDATE")


def verify_identity(policy, plan, identity):
    workflow = policy["workflow"]
    require(identity["workflow_sha256"] == workflow["sha256"], "POLICY_WORKFLOW_MISMATCH")
    plan_sha = identity["plan_sha256"] if "compat" in policy else exact_plan_id(plan)
    require(plan_sha == workflow["plan_sha256"], "POLICY_PLAN_MISMATCH")
    require(identity["workflow"] == workflow["path"], "POLICY_WORKFLOW_MISMATCH")
    require(identity["runner_sha256"] == policy["execution"]["runner_sha256"], "POLICY_RUNNER_MISMATCH")
    require(set(policy["required_jobs"]) <= {job.id for job in plan.jobs}, "POLICY_REQUIRED_JOB_MISSING")
    if policy["schema"] == 2:
        require(policy["resume"]["inputs"].keys() <= {job.id for job in plan.jobs},
                "POLICY_RESUME_UNKNOWN_JOB")


def verify_plan(policy, plan, identity, source):
    verify_identity(policy, plan, identity)
    # Inspect the bytes delivered to the guest, including Git archive attributes.
    with tarfile.open(source, mode="r:") as archive:
        for path, checksum in policy["protected_paths"].items():
            members = [member for member in archive.getmembers() if member.name == path]
            require(len(members) == 1 and members[0].isfile(), "POLICY_PROTECTED_PATH_MISMATCH")
            with archive.extractfile(members[0]) as stream:
                # The existing snapshot caps the entire archive at 256 MiB.
                require(file_digest(stream, "sha256").hexdigest() == checksum, "POLICY_PROTECTED_PATH_MISMATCH")
