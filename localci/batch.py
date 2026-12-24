"""Verify an existing integration PR, then run ordinary diagnostic CI on it."""

from contextlib import contextmanager
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from urllib.parse import quote

from . import compat_cli, project_config
from .model import Refused, SHA1, canonical, digest
from .policy import fields, matches, read_document, require
from .receipt import load_unique
from .source import git, git_env, prove

REPOSITORY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}")
MAX_MEMBERS = 12
MAX_COMMITS = 128


def add_arguments(parser):
    commands = parser.add_subparsers(dest="batch_action", required=True)
    plan = commands.add_parser("plan", help="create or recheck a batch manifest")
    review = commands.add_parser("review", help="run a diagnostic workflow on a verified batch")
    for sub in (plan, review):
        sub.add_argument("--repo", type=Path, default=Path("."))
        sub.add_argument("--batch-file", type=Path, required=sub is review,
                         help="manifest from batch plan (private regular file)")
    plan.add_argument("--github-repo", help="GitHub.com repository in owner/name form")
    plan.add_argument("--integration-pr", type=int)
    plan.add_argument("--pr", type=int, action="append", help="member PR, in integration order; repeat")
    plan.add_argument("--squash-last", action="store_true", help="verify a single final commit for the last stacked PR")
    review.add_argument("--launcher", required=True, help="reviewed launcher commit")
    review.add_argument("--adapter")
    project_config.add_selection(review)
    project_config.add_parallel(review)
    review.add_argument("--job", action="append", default=[], help="select a job group and its prerequisites; repeat")
    review.add_argument("--trusted-code", action="store_true", help="I trust all batch members and dependencies")
    review.add_argument("--out", type=Path, required=True, help="new private diagnostic receipt directory")
    review.add_argument("--resume", type=Path, help="compatible diagnostic receipt for this candidate")


def get(endpoint):
    try:
        raw = subprocess.check_output(
            ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint],
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("BATCH_GITHUB_READ_UNAVAILABLE") from error
    return load_unique(raw)


def observe(repository, integration, members):
    require(matches(REPOSITORY, repository) and repository.split("/")[1] not in {".", ".."},
            "BATCH_GITHUB_REPOSITORY")
    require(type(members) is list and 2 <= len(members) <= MAX_MEMBERS, "BATCH_MEMBER_COUNT")
    numbers = [integration, *members]
    require(all(type(number) is int and 0 < number <= 2**31 - 1 for number in numbers)
            and len(set(numbers)) == len(numbers), "BATCH_PR_NUMBERS")
    root = "repos/" + repository
    refs = {}
    pulls = []
    repository_ids = set()
    try:
        for number in numbers:
            row = get(f"{root}/pulls/{number}")
            require(row["number"] == number and row["state"] == "open",
                    f"BATCH_PR_NOT_OPEN: #{number}")
            pull = {"number": number}
            for side in ("base", "head"):
                branch = row[side]
                repo = branch["repo"]
                require(type(repo) is dict and repo["full_name"].lower() == repository.lower()
                        and type(repo["id"]) is int and repo["id"] > 0,
                        f"BATCH_PR_NOT_SAME_REPOSITORY: #{number}")
                repository_ids.add(repo["id"])
                ref, sha = branch["ref"], branch["sha"]
                require(type(ref) is str and 0 < len(ref) <= 255 and matches(SHA1, sha),
                        f"BATCH_PR_REF_INVALID: #{number}")
                require(refs.setdefault(ref, sha) == sha, f"BATCH_REF_MOVED: #{number}")
                pull[side] = {"ref": ref, "sha": sha}
            pulls.append(pull)
        require(len(repository_ids) == 1, "BATCH_REPOSITORY_ID_CHANGED")
        for ref, sha in refs.items():
            branch = get(f"{root}/branches/{quote(ref, safe='')}")
            require(branch["name"] == ref and branch["commit"]["sha"] == sha, "BATCH_REF_MOVED")
    except (AttributeError, KeyError, TypeError) as error:
        raise Refused("BATCH_GITHUB_RESPONSE_INVALID") from error
    require(len({pull["head"]["ref"] for pull in pulls}) == len(pulls), "BATCH_DUPLICATE_HEAD_REF")
    return {"repository_id": repository_ids.pop(), "integration": pulls[0], "members": pulls[1:]}


def git_output(repo, *args):
    return subprocess.check_output(git(repo, *args), env=git_env(), timeout=20,
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL).decode().strip()


@contextmanager
def history_store(repo):
    # Replay may create Git objects. Keep them and all merge configuration outside the source checkout.
    objects = git_output(repo, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    require(Path(objects).is_absolute() and "\n" not in objects and "\r" not in objects,
            "BATCH_OBJECT_STORE_PATH")
    with TemporaryDirectory(prefix="lirci-batch-") as directory:
        store = Path(directory)
        git_output(store, "init", "-q", "--bare", "--template=", "--object-format=sha1")
        (store / "objects" / "info" / "alternates").write_text(objects + "\n")
        yield store


def linear_history(repo, base, head):
    prove(repo, head, base)
    rows = git_output(repo, "rev-list", "--reverse", "--parents", f"--max-count={MAX_COMMITS + 2}",
                      f"{base}..{head}").splitlines()
    require(0 < len(rows) <= MAX_COMMITS + 1, "BATCH_COMMIT_COUNT")
    commits = []
    previous = base
    for row in rows:
        bits = row.split()
        require(len(bits) == 2 and bits[1] == previous, "BATCH_NONLINEAR_HISTORY")
        previous = bits[0]
        commits.append(previous)
    require(previous == head, "BATCH_HISTORY_HEAD_MISMATCH")
    return commits


def tree(repo, sha):
    return git_output(repo, "rev-parse", f"{sha}^{{tree}}")


def replay(repo, previous, source_parent, source, rebased):
    expected = tree(repo, rebased)
    require(expected != tree(repo, previous), f"BATCH_EMPTY_REPLAY_COMMIT: {source}")
    if source != rebased:
        try:
            merged = git_output(repo, "merge-tree", "--write-tree", "--no-messages",
                                f"--merge-base={source_parent}", previous, source)
        except subprocess.CalledProcessError as error:
            reason = "BATCH_REPLAY_CONFLICT" if error.returncode == 1 else "BATCH_REPLAY_UNAVAILABLE"
            raise Refused(f"{reason}: {source}") from error
        require(expected == merged, f"BATCH_REPLAY_TREE_MISMATCH: {source}")
    return expected


def preserved_stack(repo, integration, members, *, squash_last):
    head = integration["head"]["sha"]
    tail = members[-1]
    parent = tail["base" if squash_last else "head"]["sha"]
    if git_output(repo, "rev-list", "--parents", "--max-count=1", head).split() != [head, parent]:
        return None
    final_tree = tree(repo, head)
    if final_tree != tree(repo, tail["head"]["sha"]):
        return None
    if squash_last and final_tree == tree(repo, parent):
        return None
    prior = integration["base"]
    mappings = []
    remaining = MAX_COMMITS
    for member in members:
        if member["base"] != prior:
            return None
        base, tip = prior["sha"], member["head"]["sha"]
        prove(repo, tip, base)
        history = git_output(repo, "rev-list", "--reverse", "--topo-order", "--parents",
                             f"--max-count={remaining + 1}", f"{base}..{tip}").splitlines()
        require(0 < len(history) <= remaining, "BATCH_COMMIT_COUNT")
        squashed = squash_last and member is tail
        commits = []
        for row in history:
            sha, *parents = row.split()
            commit = {"source": sha, "tree": tree(repo, sha), "parents": parents}
            if not squashed:
                commit["rebased"] = sha
            commits.append(commit)
        mapping = {**member, "range_base": base, "commits": commits}
        if squashed:
            mapping["squashed_to"] = head
        mappings.append(mapping)
        remaining -= len(history)
        prior = member["head"]
    result = {"members": mappings, "integration_tree": final_tree, "marker": None if squash_last else head}
    if squash_last:
        result["squash_last"] = True
    return result


def prove_membership(repo, observed, *, squash_last=False):
    integration = observed["integration"]
    base = integration["base"]["sha"]
    head = integration["head"]["sha"]
    members = observed["members"]
    require(all(member["head"]["sha"] != head for member in members), "BATCH_HEAD_SHARED_WITH_MEMBER")
    require(all(pull["head"]["ref"] != integration["base"]["ref"] for pull in [integration, *members]),
            "BATCH_HEAD_IS_TARGET_REF")
    with history_store(repo) as store:
        prove(store, head, base)
        preserved = preserved_stack(store, integration, members, squash_last=squash_last)
        if preserved is not None:
            return preserved
        require(not squash_last, "BATCH_SQUASH_LAST_NOT_EXACT_STACK_DELTA")
        combined = linear_history(store, base, head)
        previous = base
        seen = set()
        allowed_bases = {integration["base"]["ref"]: base}
        offset = 0
        mappings = []
        for member in members:
            source_head = member["head"]["sha"]
            source_base = member["base"]["sha"]
            ref = member["base"]["ref"]
            require(allowed_bases.get(ref) == source_base, f"BATCH_UNDECLARED_BASE: #{member['number']}")
            prove(store, source_head, None)
            fork = git_output(store, "merge-base", "--all", source_base, source_head)
            require(matches(SHA1, fork) and (ref == integration["base"]["ref"] or fork == source_base),
                    f"BATCH_AMBIGUOUS_BASE: #{member['number']}")
            original = linear_history(store, fork, source_head)
            require(seen.isdisjoint(original), f"BATCH_DUPLICATE_SOURCE_COMMIT: #{member['number']}")
            require(offset + len(original) <= min(MAX_COMMITS, len(combined)), "BATCH_MISSING_REPLAY_COMMITS")
            source_parent = fork
            commits = []
            for source, commit in zip(original, combined[offset:offset + len(original)], strict=True):
                result_tree = replay(store, previous, source_parent, source, commit)
                commits.append({"source": source, "rebased": commit, "tree": result_tree})
                previous, source_parent = commit, source
            mappings.append({**member, "range_base": fork, "commits": commits})
            offset += len(original)
            seen.update(original)
            allowed_bases[member["head"]["ref"]] = source_head
        marker = head if offset == len(combined) - 1 else None
        final_tree = tree(store, head)
        require(offset == len(combined) or (marker and final_tree == tree(store, previous)),
                "BATCH_EXTRA_INTEGRATION_CHANGES")
    return {"members": mappings, "integration_tree": final_tree, "marker": marker}


def verify_workflow_history(repo, manifest, paths):
    commits = set()
    for member in manifest["members"]:
        for commit in member["commits"]:
            commits.add(commit["source"])
            if "rebased" in commit:
                commits.add(commit["rebased"])
        if "squashed_to" in member:
            commits.add(member["squashed_to"])
    for sha in sorted(commits):
        change = git_output(repo, "--literal-pathspecs", "diff-tree", "-r", "-m", "--no-commit-id",
                            "--name-only", sha, "--", *paths)
        require(not change, f"BATCH_WORKFLOW_HISTORY_CHANGED: {sha}")


def dispatch(args, backend_factory):
    if args.batch_action == "review":
        require(args.trusted_code, "TRUSTED_CODE_CONFIRMATION_REQUIRED")
    saved = None
    squash_last = getattr(args, "squash_last", False)
    if args.batch_file is not None:
        require(not squash_last
                and not any(getattr(args, name, None) is not None for name in ("github_repo", "integration_pr", "pr")),
                "BATCH_FILE_CONFLICT")
        saved = read_document(args.batch_file)
        keys = "schema repository repository_id integration members integration_tree marker"
        if type(saved) is dict and "squash_last" in saved:
            require(saved["squash_last"] is True, "BATCH_MANIFEST_SCHEMA")
            squash_last = True
            keys += " squash_last"
        fields(saved, keys, "BATCH_MANIFEST_SCHEMA")
        require(type(saved["schema"]) is int and saved["schema"] == 1, "BATCH_MANIFEST_SCHEMA")
        try:
            repository = saved["repository"]
            integration = saved["integration"]["number"]
            members = [member["number"] for member in saved["members"]]
        except (KeyError, TypeError) as error:
            raise Refused("BATCH_MANIFEST_SCHEMA") from error
    else:
        repository, integration, members = args.github_repo, args.integration_pr, args.pr
    observed = observe(repository, integration, members)
    manifest = {"schema": 1, "repository": repository, **observed,
                **prove_membership(args.repo, observed, squash_last=squash_last)}
    require(saved is None or canonical(saved) == canonical(manifest), "BATCH_MANIFEST_CHANGED")
    if args.batch_action == "plan":
        require(observe(repository, integration, members) == observed, "BATCH_MANIFEST_CHANGED")
        return manifest, 0

    candidate = observed["integration"]
    compat_args = SimpleNamespace(
        compat_action="resume" if args.resume is not None else "run",
        repo=args.repo, launcher=args.launcher, adapter=args.adapter, manifest=args.manifest,
        profile=args.profile, parallel=args.parallel, job=args.job, out=args.out,
        receipt=args.resume, trusted_code=args.trusted_code, checkout=None,
        head=candidate["head"]["sha"], base=candidate["base"]["sha"],
        base_ref=candidate["base"]["ref"], event="pull_request",
    )
    adapter = project_config.resolve(compat_args)["settings"]["adapter"]["value"]
    config, _ = compat_cli.read_config(SimpleNamespace(repo=args.repo, launcher=args.launcher, adapter=adapter))
    paths = [adapter, config["workflow"]]
    if args.manifest is not None:
        paths.append(args.manifest)
    verify_workflow_history(args.repo, manifest, paths)
    require(observe(repository, integration, members) == observed, "BATCH_MANIFEST_CHANGED")
    result, code = compat_cli.dispatch(compat_args, backend_factory)
    report = {
        "schema": 1, "diagnostic_only": True, "manifest_sha256": digest(canonical(manifest)),
        "integration": candidate, "members": [
            {"number": member["number"], "head_sha": member["head"]["sha"], "standalone_tested": False}
            for member in observed["members"]
        ],
        "receipt_dir": str(args.out), "receipt": result["receipt"],
        "diagnostic_result": {0: "pass", 1: "fail", 2: "incomplete"}[code],
    }
    try:
        report["freshness"] = "current" if observe(repository, integration, members) == observed else "stale"
    except Refused as error:
        report["freshness"] = "unverified"
        report["freshness_error"] = str(error)
    return report, code if report["freshness"] == "current" else 2
