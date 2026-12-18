"""Offline policy evaluation for fresh, controller-authorized runs."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from time import time

from .backend import workload
from .intent import issue, read_intent, transaction
from .model import Refused, canonical, digest, exact_plan_id
from .policy import load_candidate, load_policy, matches, require, require_external_inputs, verify_plan
from .receipt import ATTEMPT, verify
from .scheduler import schedule
from .source import prove, runner_digest, snapshot, workflow_bytes
from .workflow import parse


def add_arguments(parser):
    commands = parser.add_subparsers(dest="attest_action", required=True)
    for action in ("run", "verify"):
        sub = commands.add_parser(action)
        sub.add_argument("--repo", type=Path, required=True, help="operator-selected local Git checkout")
        sub.add_argument("--policy", type=Path, required=True, help="private policy JSON")
        sub.add_argument("--candidate", type=Path, required=True, help="private, current candidate JSON")
        sub.add_argument("--state", type=Path, required=True, help="private controller state directory")
        if action == "run":
            sub.add_argument("--trusted-code", action="store_true")
            sub.add_argument("--parallel", type=int, default=2, choices=[1, 2, 4])
        else:
            sub.add_argument("--request", required=True, help="request ID from attest run")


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


def trusted_context(args, now):
    policy = load_policy(args.policy)
    candidate = load_candidate(args.candidate, policy, now)
    return policy, {"candidate": candidate, "policy_sha256": digest(canonical(policy))}


def dispatch(args, backend_factory, clock=lambda: int(time())):
    require_external_inputs(args.repo, args.policy, args.candidate, args.state)
    policy, context = trusted_context(args, clock())
    try:
        if args.attest_action == "run":
            return run(args, policy, context, backend_factory, clock)
        return evaluate(args, policy, context, clock)
    except sqlite3.Error as error:
        raise Refused("INTENT_LEDGER_UNAVAILABLE") from error
