"""Offline policy evaluation for controller-authorized attempts."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from types import SimpleNamespace
from time import time

from . import compat_cli, evidence
from .case_runtime import Runtime, git_bundle
from .cases import Cases
from .backend import workload
from .intent import insert_intent, issue, read_intent, transaction
from .model import HEX256, Plan, Refused, canonical, digest, exact_plan_id
from .policy import load_candidate, load_policy, matches, require, require_external_inputs, verify_identity, verify_plan
from .receipt import ATTEMPT, load_unique, private_dir, read_at, verify
from .scheduler import schedule
from .source import git, git_env, prove, runner_digest, snapshot, workflow_bytes
from .workflow import parse


def add_arguments(parser):
    commands = parser.add_subparsers(dest="attest_action", required=True)
    for action in ("run", "resume", "verify", "evidence", "preflight"):
        sub = commands.add_parser(action)
        sub.add_argument("--repo", type=Path, required=True, help="operator-selected local Git checkout")
        sub.add_argument("--policy", type=Path, required=True, help="private policy JSON")
        sub.add_argument("--candidate", type=Path, required=True, help="private, current candidate JSON")
        sub.add_argument("--state", type=Path, required=True, help="private controller state directory")
        if action in ("run", "resume"):
            sub.add_argument("--trusted-code", action="store_true")
            sub.add_argument("--parallel", type=int, default=2, choices=[1, 2, 4])
            if action == "resume":
                sub.add_argument("--parent", required=True, help="explicit sealed parent receipt SHA-256")
        elif action == "preflight":
            sub.add_argument("--parent", help="optional sealed parent receipt SHA-256 to inspect reuse eligibility")
            sub.add_argument("--offline", action="store_true", help="skip live Lima VM doctor probe")
        else:
            sub.add_argument("--request", required=True, help="request ID from attest run or resume")


@contextmanager
def prepared(repo, policy, candidate):
    sha, base = candidate["head_sha"], candidate["base_sha"]
    name = policy["workflow"]["path"]
    prove(repo, sha, base)
    raw = workflow_bytes(repo, sha, name)
    plan = parse(raw)
    for job in plan.jobs:
        workload(job, "0" * 32)
    with snapshot(repo, sha, base, name, raw) as (source, archive_sha):
        identity = {"sha": sha, "base": base, "workflow": name, "workflow_sha256": digest(raw),
                    "source_sha256": archive_sha, "runner_sha256": runner_digest(),
                    "plan_sha256": exact_plan_id(plan), "backend_sha256": policy["execution"]["backend_sha256"]}
        verify_plan(policy, plan, identity, source)
        yield plan, identity, source


def fresh_receipt(directory, plan, identity, attempt):
    receipt, rows, _ = verify(directory, plan, identity)
    require(receipt["attempt"] == attempt, "RUN_INTENT_ATTEMPT_MISMATCH")
    require(all(row["reused_from"] is None for row in rows.values()), "RESUMED_EVIDENCE_REFUSED")
    return digest(canonical(receipt)), rows


def run(args, policy, context, backend_factory, clock):
    require(args.trusted_code, "TRUSTED_CODE_CONFIRMATION_REQUIRED")
    request_id, attempt = issue(args.state, context, clock(), policy["max_age_seconds"])
    directory = args.state / request_id
    with prepared(args.repo, policy, context["candidate"]) as (plan, identity, source):
        backend = backend_factory()
        with backend.lease() as finish:
            if backend.fingerprint != identity["backend_sha256"]:
                finish.append(True)
                raise Refused("POLICY_BACKEND_MISMATCH")
            directory.mkdir(mode=0o700)
            _, complete, infra = schedule(plan, directory, identity, attempt, backend, source, args.parallel)
            require(complete and not infra, "INCOMPLETE_OR_INTERRUPTED_RUN")
            receipt_sha, rows = fresh_receipt(directory, plan, identity, attempt)
            finish.append(True)
    with transaction(args.state) as db:
        read_intent(db, request_id, context, clock())
        db.execute("UPDATE intents_v1 SET receipt_sha = ? WHERE request_id = ?", (receipt_sha, request_id))
    passed = all(row["status"] == "pass" for row in rows.values())
    return {"schema": 1, "request_id": request_id, "receipt_sha256": receipt_sha,
            "execution": "pass" if passed else "fail"}, 0 if passed else 1


def evaluate(args, policy, context, clock):
    request_id = args.request
    require(matches(ATTEMPT, request_id), "INVALID_REQUEST_ID")
    with transaction(args.state) as db:
        row = read_intent(db, request_id, context, clock())
        require(row["receipt_sha"] is not None, "RUN_INTENT_UNSEALED")
    with prepared(args.repo, policy, context["candidate"]) as (plan, identity, _):
        receipt_sha, rows = fresh_receipt(args.state / request_id, plan, identity, row["attempt"])
    require(receipt_sha == row["receipt_sha"], "RUN_INTENT_RECEIPT_CHANGED")
    # The conservative alpha requires every planned job to pass.
    failed = sorted(name for name, result in rows.items() if result["status"] != "pass")
    with transaction(args.state) as db:
        now = clock()
        require(trusted_context(args, now)[1] == context, "RUN_INTENT_CONTEXT_CHANGED")
        read_intent(db, request_id, context, now)
        decision = {"schema": 1, "decision": "refused" if failed else "eligible",
                    "failed_jobs": failed, "request_id": request_id,
                    "issued_at": row["issued_at"], "expires_at": row["expires_at"], "decided_at": now,
                    **context, "execution_identity": identity, "receipt_sha256": receipt_sha,
                    "provenance": {"mode": "fresh", "attempt": row["attempt"]}}
        db.execute("UPDATE intents_v1 SET decision = ? WHERE request_id = ?", (canonical(decision), request_id))
    return decision, 1 if failed else 0


@dataclass
class SealedPlan:
    plan: Plan
    identity: dict
    source: Path
    compiled: dict | None = None
    profile: dict | None = None


@contextmanager
def prepared_sealed(repo, policy, candidate, *, bundle=True):
    if "compat" not in policy:
        with prepared(repo, policy, candidate) as (plan, identity, source):
            yield SealedPlan(plan, identity, source)
        return
    sha, base = candidate["head_sha"], candidate["base_sha"]
    args = SimpleNamespace(repo=repo, head=sha, base=base, checkout=None, event="pull_request",
                           base_ref=candidate["target_branch"], **policy["compat"])
    checkout, compiled, identity, profile, plan = compat_cli.prepare(args)
    identity["backend_sha256"] = policy["execution"]["backend_sha256"]
    verify_identity(policy, plan, identity)
    require(policy["resume"]["inputs"].keys() <= set(compiled["reuse"]), "POLICY_COMPAT_REUSE_NOT_APPROVED")
    for path, checksum in policy["protected_paths"].items():
        entry = subprocess.check_output(git(repo, "ls-tree", "-z", checkout, "--", path),
                                        env=git_env(), timeout=12, stderr=subprocess.PIPE)
        mode, _, _ = entry.partition(b" ")
        require(mode in {b"100644", b"100755"}, "POLICY_PROTECTED_PATH_MISMATCH")
        require(digest(compat_cli.git_read(repo, checkout, path, limit=8 << 20, allow_empty=True)) == checksum,
                "POLICY_PROTECTED_PATH_MISMATCH")
    if not bundle:
        yield SealedPlan(plan, identity, None, compiled, profile)
        return
    with git_bundle(repo, checkout) as source:
        yield SealedPlan(plan, identity, source, compiled, profile)


def run_sealed(args, policy, context, backend_factory, clock):
    require(args.trusted_code, "TRUSTED_CODE_CONFIRMATION_REQUIRED")
    parent_sha = getattr(args, "parent", None)
    require(parent_sha is None or matches(HEX256, parent_sha), "INVALID_PARENT_RECEIPT_SHA256")
    with prepared_sealed(args.repo, policy, context["candidate"]) as prepared_run:
        plan, identity, source = prepared_run.plan, prepared_run.identity, prepared_run.source
        backend = backend_factory()
        with backend.lease() as finish:
            if backend.fingerprint != identity["backend_sha256"]:
                finish.append(True)
                raise Refused("POLICY_BACKEND_MISMATCH")
            contract = evidence.contract_for(context, identity, backend.generation(), plan, policy, prepared_run.compiled)
            try:
                with transaction(args.state, initialize=True) as db:
                    evidence.initialize(db)
                    now = clock()
                    require(trusted_context(args, now)[1] == context, "RUN_INTENT_CONTEXT_CHANGED")
                    parent = evidence.read_chain(db, parent_sha, contract, now, extra_depth=1)
                    previous = evidence.reusable(db, parent, contract, now)
                    replay = evidence.case_replay(db, previous) if prepared_run.compiled is not None else None
                    request, attempt = insert_intent(db, context, now, policy["max_age_seconds"])
                    auth = evidence.authorization(contract, read_intent(db, request, context, now), parent_sha)
                    db.execute("INSERT INTO evidence_v2 (request_id, authorization) VALUES (?, ?)",
                               (request, canonical(auth)))
                directory = args.state / request
                directory.mkdir(mode=0o700)
            except (Refused, OSError, sqlite3.Error):
                finish.append(True)  # No job was started.
                raise
            timestamps = {}

            def observed(job):
                timestamps[job] = clock()

            driver = None
            if prepared_run.compiled is not None:
                runtime = Runtime(backend, "/var/tmp/lx" + attempt[:12], prepared_run.profile)
                runtime.stage(source)
                driver = Cases(prepared_run.compiled, directory, backend=runtime, replay=replay,
                               reuse=policy["resume"]["inputs"])
            _, complete, infra = schedule(plan, directory, identity, attempt, backend, source,
                                          args.parallel, previous, observe=observed, case_driver=driver)
            require(complete and not infra, "INCOMPLETE_OR_INTERRUPTED_RUN")
            raw, rows, logs = verify(directory, plan, identity, case_driver=driver)
            require(raw["attempt"] == attempt, "RUN_INTENT_ATTEMPT_MISMATCH")
            if driver is not None:
                runtime.dispose()
            backend.confirm_generation()
            finish.append(True)
    with transaction(args.state) as db:
        now = clock()
        require(trusted_context(args, now)[1] == context, "RUN_INTENT_CONTEXT_CHANGED")
        read_intent(db, request, context, now)
        verified = evidence.seal(db, request, auth, rows, logs, timestamps, parent, now, driver=driver)
    passed = not evidence.unsuccessful(verified, contract)
    return {"schema": 2, "request_id": request, "receipt_sha256": verified.sha,
            "execution": "pass" if passed else "fail", "provenance": verified.provenance()}, 0 if passed else 1


def evaluate_sealed(args, policy, context, clock):
    request = args.request
    require(matches(ATTEMPT, request), "INVALID_REQUEST_ID")
    with prepared_sealed(args.repo, policy, context["candidate"]) as prepared_run:
        plan, identity = prepared_run.plan, prepared_run.identity
        with transaction(args.state) as db:
            now = clock()
            require(trusted_context(args, now)[1] == context, "RUN_INTENT_CONTEXT_CHANGED")
            if args.attest_action == "evidence":
                intent = db.execute("SELECT * FROM intents_v1 WHERE request_id = ?", (request,)).fetchone()
                require(intent is not None, "UNKNOWN_RUN_INTENT")
            else:
                intent = read_intent(db, request, context, now)
            require(intent["receipt_sha"] is not None, "RUN_INTENT_UNSEALED")
            stored = evidence.request_contract(db, request)
            contract = evidence.contract_for(context, identity, stored["generation"], plan, policy, prepared_run.compiled)
            require(stored == contract, "EVIDENCE_IDENTITY_MISMATCH")
            result = evidence.verified_decision_evidence(db, intent["receipt_sha"], contract, now)
            require(result.receipt["authorization"]["request"] == request, "EVIDENCE_REQUEST_MISMATCH")
            if args.attest_action == "evidence":
                return {"schema": 2, "receipt_sha256": result.sha, "receipt": result.receipt,
                        "origins": {job: {"result_sha256": sha, "completed_at": completed}
                                    for job, (sha, completed) in result.origins.items()}}, 0
            failed = evidence.unsuccessful(result, contract)
            now = clock()
            require(trusted_context(args, now)[1] == context, "RUN_INTENT_CONTEXT_CHANGED")
            read_intent(db, request, context, now)
            evidence.require_current_results(result, contract, now)
            decision = {"schema": 2, "decision": "refused" if failed else "eligible",
                        "failed_jobs": failed, "request_id": request,
                        "issued_at": intent["issued_at"], "expires_at": intent["expires_at"], "decided_at": now,
                        **context, "execution_identity": identity, "receipt_sha256": result.sha,
                        "provenance": result.provenance()}
            db.execute("UPDATE intents_v1 SET decision = ? WHERE request_id = ?", (canonical(decision), request))
    return decision, 1 if failed else 0


def _read_generation_readonly(backend):
    home = getattr(backend, "home", None)
    if home is None:
        return None
    try:
        with private_dir(Path(home)) as directory:
            data = load_unique(read_at(directory, "resume-generation.json", 4096))
    except (FileNotFoundError, Refused, OSError, ValueError):
        return None
    if (type(data) is dict and data.keys() == {"disk", "boot", "runtime", "id", "closed"}
            and type(data["closed"]) is bool):
        return data
    return None


def preflight(args, policy, context, backend_factory, clock):
    """Read-only advisory readiness check before attest run/resume; never mutates state or VM."""
    now = clock()
    blockers = []
    warnings = []
    parent_sha = getattr(args, "parent", None)
    if parent_sha is not None and not matches(HEX256, parent_sha):
        raise Refused("INVALID_PARENT_RECEIPT_SHA256")

    # Always validate controller state directory permissions up front (matches intent.transaction).
    with private_dir(args.state):
        pass

    if policy["schema"] == 2:
        cm = prepared_sealed(args.repo, policy, context["candidate"], bundle=False)
    else:
        @contextmanager
        def _v1():
            with prepared(args.repo, policy, context["candidate"]) as (p, ident, src):
                yield SealedPlan(p, ident, src)
        cm = _v1()

    with cm as prepared_run:
        plan, identity, compiled = prepared_run.plan, prepared_run.identity, prepared_run.compiled
        all_jobs = [job.id for job in plan.jobs]
        configured_reuse = sorted(policy["resume"]["inputs"]) if policy["schema"] == 2 else []
        adapter_reuse = sorted(compiled["reuse"]) if compiled is not None else []
        unconfigured = sorted(set(adapter_reuse) - set(configured_reuse))
        if adapter_reuse and not configured_reuse:
            warnings.append("EMPTY_RESUME_INPUTS: adapter permits reusable jobs, but policy.resume.inputs is empty")
        elif unconfigured:
            warnings.append("PARTIAL_RESUME_INPUTS: some adapter-reusable jobs are omitted from policy.resume.inputs")

        offline = bool(getattr(args, "offline", False))
        vm_info = {"checked": False}
        live_generation = None
        if not offline:
            try:
                backend = backend_factory()
                doctor = backend.verify()
                fingerprint_match = backend.fingerprint == identity["backend_sha256"]
                gen = _read_generation_readonly(backend)
                live_disk_boot = None
                if hasattr(backend, "_generation_identity"):
                    live_disk_boot = backend._generation_identity()
                gen_closed = bool(gen and gen["closed"])
                gen_matches_live = False
                if gen and not gen_closed and gen["runtime"] == backend.fingerprint:
                    if live_disk_boot is None or (gen["disk"], gen["boot"]) == live_disk_boot:
                        gen_matches_live = True
                live_generation = gen["id"] if gen_matches_live else None
                vm_info = {
                    "checked": True,
                    "backend_sha256": backend.fingerprint,
                    "backend_sha256_match": fingerprint_match,
                    "host_loopback": doctor.get("host_loopback"),
                    "amd64_binfmt": doctor.get("amd64_binfmt"),
                    "generation_id": live_generation,
                    "generation_closed": gen_closed if gen else None,
                }
                if not fingerprint_match:
                    blockers.append("POLICY_BACKEND_MISMATCH")
                if gen_closed:
                    blockers.append("LIMA_GENERATION_CLOSED")
                if doctor.get("host_loopback") is not False:
                    warnings.append("HOST_LOOPBACK_NOT_DISABLED")
            except (Refused, OSError) as error:
                vm_info = {"checked": True, "error": str(error)}
                blockers.append(str(error))

        parent_info = {
            "requested": parent_sha,
            "status": "none",
            "reason": None,
            "reusable_jobs": [],
            "execute_jobs": all_jobs,
        }
        if parent_sha is not None:
            if policy["schema"] != 2:
                parent_info["status"] = "incompatible"
                parent_info["reason"] = "ATTESTED_RESUME_POLICY_REQUIRED"
                blockers.append("ATTESTED_RESUME_POLICY_REQUIRED")
            else:
                try:
                    with private_dir(args.state) as state_fd:
                        try:
                            db_fd = os.open("intents.sqlite3", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=state_fd)
                        except FileNotFoundError as error:
                            raise Refused("LEDGER_NOT_FOUND") from error
                        try:
                            info = os.fstat(db_fd)
                            require(
                                stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                                and info.st_nlink == 1 and not (info.st_mode & 0o077),
                                "UNSAFE_INTENT_LEDGER",
                            )
                            expected_id = (info.st_dev, info.st_ino)
                        finally:
                            os.close(db_fd)
                        resolved_db = args.state.resolve() / "intents.sqlite3"
                        with closing(sqlite3.connect(
                            resolved_db.as_uri() + "?mode=ro", uri=True, isolation_level=None
                        )) as db:
                            post = resolved_db.lstat()
                            require((post.st_dev, post.st_ino) == expected_id, "UNSAFE_INTENT_LEDGER")
                            db.execute("PRAGMA query_only = ON")
                            db.execute("BEGIN")
                            db.row_factory = sqlite3.Row
                            try:
                                row = db.execute(
                                    "SELECT authorization FROM evidence_v2 WHERE sha = ?", (parent_sha,)
                                ).fetchone()
                                if row is None:
                                    raise Refused("EVIDENCE_SEAL_UNAVAILABLE_OR_SIZE_LIMIT")
                                stored_auth = json.loads(row["authorization"])
                                parent_gen = stored_auth["contract"]["generation"]
                                if not offline:
                                    if live_generation is None or live_generation != parent_gen:
                                        raise Refused("EVIDENCE_GENERATION_MISMATCH")
                                effective_gen = live_generation if not offline else parent_gen
                                contract = evidence.contract_for(
                                    context, identity, effective_gen, plan, policy, compiled
                                )
                                parent = evidence.read_chain(db, parent_sha, contract, now, extra_depth=1)
                                prev = evidence.reusable(db, parent, contract, now)
                                reusable = sorted(prev[1].keys()) if prev else []
                                reusable_set = set(reusable)
                                parent_info = {
                                    "requested": parent_sha,
                                    "status": "compatible",
                                    "reason": None,
                                    "reusable_jobs": reusable,
                                    "execute_jobs": [j for j in all_jobs if j not in reusable_set],
                                }
                                if not reusable:
                                    warnings.append("PARENT_HAS_ZERO_REUSABLE_JOBS")
                            finally:
                                db.execute("ROLLBACK")
                except (Refused, sqlite3.Error, OSError, ValueError, KeyError) as error:
                    parent_info["status"] = "incompatible"
                    parent_info["reason"] = str(error)
                    blockers.append(str(error))

    ready = not blockers
    report = {
        "schema": policy["schema"],
        "advisory_only": True,
        "ready": ready,
        "blockers": blockers,
        "warnings": warnings,
        "candidate": context["candidate"],
        "policy_sha256": context["policy_sha256"],
        "execution_identity": identity,
        "jobs": all_jobs,
        "reuse": {
            "configured_jobs": configured_reuse,
            "adapter_reusable_jobs": adapter_reuse,
            "unconfigured_adapter_jobs": unconfigured,
        },
        "vm": vm_info,
        "parent": parent_info,
    }
    return report, 0 if ready else 1


def trusted_context(args, now):
    policy = load_policy(args.policy)
    candidate = load_candidate(args.candidate, policy, now)
    return policy, {"candidate": candidate, "policy_sha256": digest(canonical(policy))}


def dispatch(args, backend_factory, clock=lambda: int(time())):
    require_external_inputs(args.repo, args.policy, args.candidate, args.state)
    policy, context = trusted_context(args, clock())
    try:
        if args.attest_action == "preflight":
            return preflight(args, policy, context, backend_factory, clock)
        if policy["schema"] == 2:
            if args.attest_action in ("run", "resume"):
                return run_sealed(args, policy, context, backend_factory, clock)
            return evaluate_sealed(args, policy, context, clock)
        require(args.attest_action in ("run", "verify"), "ATTESTED_RESUME_POLICY_REQUIRED")
        if args.attest_action == "run":
            return run(args, policy, context, backend_factory, clock)
        return evaluate(args, policy, context, clock)
    except sqlite3.Error as error:
        raise Refused("INTENT_LEDGER_UNAVAILABLE") from error
