"""Private project workflow driver with stable plans and verified diagnostic resume."""
import os
from pathlib import Path
import re
import subprocess
import uuid

from . import compat, project_config
from .case_runtime import Runtime, git_bundle
from .cases import Cases
from .model import Job, Plan, Refused, canonical, digest, pinned_image
from .policy import COMPAT_ADAPTER_PATH
from .receipt import load_unique, verify
from .scheduler import schedule
from .source import git, git_env, prove, runner_digest, workflow_bytes

IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


def add_arguments(parser):
    commands = parser.add_subparsers(dest="compat_action", required=True)
    for action in ("plan", "run", "resume", "inspect"):
        sub = commands.add_parser(action)
        sub.add_argument("--repo", type=Path, required=True)
        sub.add_argument("--head", required=True)
        sub.add_argument("--base", required=True)
        sub.add_argument("--checkout", help="explicit integration commit, when the workflow requires it")
        sub.add_argument("--launcher", required=True, help="exact independently reviewed launcher commit")
        sub.add_argument("--adapter")
        project_config.add_selection(sub)
        sub.add_argument("--base-ref", default="main")
        sub.add_argument("--event", default="pull_request", choices=("pull_request", "push", "workflow_dispatch"))
        sub.add_argument("--job", action="append", default=[], metavar="JOB",
                         help="select a workflow job and its prerequisites; repeat to select several jobs")
        if action in ("run", "resume"):
            sub.add_argument("--out", type=Path, required=True)
            project_config.add_parallel(sub)
            sub.add_argument("--trusted-code", action="store_true")
        if action in ("resume", "inspect"):
            sub.add_argument("--receipt", type=Path, required=True)


def git_read(repo, sha, path, limit=64 * 1024, *, allow_empty=False):
    name = f"{sha}:{path}"
    size = int(subprocess.check_output(git(repo, "cat-file", "-s", name), env=git_env(), timeout=12))
    minimum = 0 if allow_empty else 1
    if not minimum <= size <= limit:
        raise Refused("COMPAT_GIT_FILE_SIZE")
    return subprocess.check_output(git(repo, "cat-file", "blob", name), env=git_env(), timeout=12)


def image(value):
    return pinned_image(value) or type(value) is str and IMAGE_ID.fullmatch(value) is not None


def read_config(args):
    if not COMPAT_ADAPTER_PATH.fullmatch(args.adapter):
        raise Refused("COMPAT_ADAPTER_PATH")
    prove(args.repo, args.launcher, None)
    raw = git_read(args.repo, args.launcher, args.adapter)
    config = load_unique(raw)
    fields = {"schema", "workflow", "tools", "worker_image", "service_images", "resource_label", "repository",
              "guest_docker", "cache", "reuse"}
    if type(config) is not dict or config.keys() != fields or type(config["schema"]) is not int or config["schema"] != 1:
        raise Refused("COMPAT_ADAPTER_SCHEMA")
    if type(config["workflow"]) is not str:
        raise Refused("COMPAT_WORKFLOW_PATH")
    if not image(config["worker_image"]) or type(config["service_images"]) is not dict or not all(
        image(ref) for ref in config["service_images"].values()
    ):
        raise Refused("COMPAT_ADAPTER_IMAGE_PIN")
    for field, matcher in (("resource_label", r"[a-zA-Z0-9_.-]{1,80}"),
                           ("repository", r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"),
                           ("cache", r"[a-zA-Z0-9_.-]{0,80}")):
        if type(config[field]) is not str or not re.fullmatch(matcher, config[field]):
            raise Refused("COMPAT_ADAPTER_" + field.upper())
    if type(config["guest_docker"]) is not bool:
        raise Refused("COMPAT_ADAPTER_GUEST_DOCKER")
    return config, digest(raw)


def select_jobs(nodes, groups):
    requested = set(groups)
    unknown = requested - {node["job"] for node in nodes}
    if unknown:
        raise Refused("COMPAT_UNKNOWN_JOB: " + ", ".join(repr(name) for name in sorted(unknown)))
    selected = {node["id"] for node in nodes if node["job"] in requested}
    # The compiler emits dependencies first. In reverse order each selected case
    # can add its prerequisites before their turn, including expanded matrices.
    for node in reversed(nodes):
        if node["id"] in selected:
            selected.update(node["needs"])
    return [node for node in nodes if node["id"] in selected]


def prepare(args, *, selected_jobs=()):
    prove(args.repo, args.head, args.base)
    checkout = args.checkout or args.head
    prove(args.repo, checkout, args.head)
    config, adapter_sha = read_config(args)
    workflow = config["workflow"]
    raw = workflow_bytes(args.repo, args.head, workflow)
    if (workflow_bytes(args.repo, args.launcher, workflow) != raw
            or workflow_bytes(args.repo, checkout, workflow) != raw):
        raise Refused("COMPAT_WORKFLOW_DIFFERS_FROM_TRUSTED_LAUNCHER")
    compiled = compat.plan(raw, config["tools"], head=args.head, base=args.base,
                           event=args.event, base_ref=args.base_ref, tree=checkout)
    for node in compiled["jobs"]:
        required = {service["image"] for service in node["services"].values()}
        if not required <= config["service_images"].keys():
            raise Refused("COMPAT_SERVICE_IMAGE_UNPINNED: " + node["id"])
    reuse_groups = compat.words(config["reuse"], "adapter.reuse")
    if set(reuse_groups) - {node["job"] for node in compiled["jobs"]}:
        raise Refused("COMPAT_ADAPTER_REUSE_JOB")
    if selected_jobs:
        compiled["jobs"] = select_jobs(compiled["jobs"], selected_jobs)
    compiled["launcher"] = args.launcher
    compiled["adapter_sha256"] = adapter_sha
    compiled["reuse"] = [node["id"] for node in compiled["jobs"] if node["job"] in reuse_groups]
    identity = {"sha": args.head, "base": args.base, "workflow": workflow, "workflow_sha256": digest(raw),
                "source_sha256": digest(canonical(compiled["source"])),
                "runner_sha256": runner_digest(), "plan_sha256": digest(canonical(compiled))}
    runtime = {name: config[name] for name in
               ("worker_image", "service_images", "guest_docker", "resource_label", "repository", "cache")}
    plan = Plan(tuple(Job(item["id"], tuple(item["needs"]), item["timeout"] * 60, (), {}) for item in compiled["jobs"]))
    return checkout, compiled, identity, runtime, plan


def successful(receipt):
    states = [row["status"] for row in receipt["results"]]
    return receipt["complete"] and "pass" in states and all(state in {"pass", "skipped"} for state in states)


def dispatch(args, backend_factory):
    action = args.compat_action
    settings = project_config.resolve(args)["settings"]
    args.adapter = settings["adapter"]["value"]
    checkout, compiled, identity, profile, plan = prepare(args, selected_jobs=args.job)
    reuse = compiled["reuse"]
    if action == "plan":
        return {"identity_without_runtime": identity, **compiled}, 0
    if action == "inspect":
        evidence = Cases(compiled, args.receipt, reuse=reuse)
        receipt, _, _ = verify(args.receipt, plan, identity, case_driver=evidence)
        return {"receipt": receipt, "cases": evidence.results}, 0 if successful(receipt) else 1
    if not args.trusted_code:
        raise Refused("TRUSTED_CODE_CONFIRMATION_REQUIRED")
    if os.path.lexists(args.out):
        raise Refused("OUTPUT_EXISTS: choose a new directory")
    backend = backend_factory()
    with backend.lease() as finish:
        identity["backend_sha256"] = backend.fingerprint
        replay = previous = None
        try:
            if action == "resume":
                replay = Cases(compiled, args.receipt, reuse=reuse)
                previous = verify(args.receipt, plan, identity, case_driver=replay)
            parent_fd = os.open(args.out.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.mkdir(args.out.name, 0o700, dir_fd=parent_fd)
            finally:
                os.close(parent_fd)
            source = git_bundle(args.repo, checkout)
        except (OSError, ValueError):
            finish.append(True)
            raise
        attempt = uuid.uuid4().hex
        runtime = Runtime(backend, "/var/tmp/lx" + attempt[:12], profile)
        with source as bundle:
            runtime.stage(bundle)
        results = Cases(compiled, args.out, backend=runtime, replay=replay, reuse=reuse)
        _, complete, infra = schedule(plan, args.out, identity, attempt, backend, None,
                                      settings["parallel"]["value"], previous, case_driver=results)
        receipt, _, _ = verify(args.out, plan, identity, allow_partial=not complete, case_driver=results)
        if not infra:
            runtime.dispose()
            finish.append(True)
    return {"receipt": receipt, "cases": results.results}, 2 if infra else 0 if successful(receipt) else 1
