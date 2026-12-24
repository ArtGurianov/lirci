from argparse import ArgumentParser
from functools import partial
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import uuid

from . import __version__
from . import attestation, batch
from . import compat_cli, mcp_server, onboarding, project_config, publisher, resources
from .backend import Lima, workload
from .model import Refused, digest, exact_plan_id
from .receipt import export_verified, verify
from .scheduler import schedule
from .source import prove, runner_digest, snapshot, workflow_bytes
from .workflow import parse


def arguments(argv, prog):
    cli = ArgumentParser(prog=prog, description="Private diagnostic CI, trusted code only")
    cli.add_argument("--version", action="version", version=__version__)
    cli.add_argument("--lima-home", type=Path, help="absolute path to a separate dedicated Lima directory")
    group = cli.add_subparsers(dest="action", required=True)
    doctor = group.add_parser("doctor", help="probe the dedicated Lima VM; does not execute workflow jobs")
    doctor.add_argument("--json", action="store_true")
    attestation.add_arguments(group.add_parser("attest", help="evaluate an offline execution policy"))
    compat_cli.add_arguments(group.add_parser("compat", help="run a reviewed project workflow subset"))
    batch.add_arguments(group.add_parser("batch", help="plan or review an integration PR"))
    project_config.add_arguments(group.add_parser("config", help="validate or resolve a project manifest"))
    resources.add_arguments(group.add_parser("cache", help="warm or inspect pinned guest images"))
    publisher.add_arguments(group.add_parser("publish-check", help="publish an advisory GitHub check"))
    onboarding.add_arguments(group.add_parser("vm", help="inspect or initialize a hardened dedicated Lima VM"))
    mcp_server.add_arguments(group.add_parser("mcp", help="run a stdio JSON-RPC MCP server for AI coding agents"))
    for action in ("plan", "run", "resume", "inspect"):
        sub = group.add_parser(action)
        sub.add_argument("--repo", type=Path, default=Path("."))
        sub.add_argument("--sha", required=True)
        sub.add_argument("--base")
        sub.add_argument("--workflow", required=True)
        if action in {"run", "resume"}:
            sub.add_argument("--out", type=Path, required=True, help="private run directory (must not exist)")
            sub.add_argument("--parallel", type=int, default=2, choices=[1, 2, 4])
            sub.add_argument("--trusted-code", action="store_true",
                             help="I trust the entire commit, workflow and build dependencies")
        if action in {"resume", "inspect"}:
            sub.add_argument("--receipt", type=Path, required=True, help="existing private run directory")
        if action == "inspect":
            sub.add_argument("--allow-partial", action="store_true")
            sub.add_argument("--json", action="store_true")
            sub.add_argument("--export", type=Path, help="copy only verified results into a new private directory")
    return cli.parse_args(argv)


def emit(value):
    print(json.dumps(value, indent=2, ensure_ascii=True))


def main(argv=None, backend_factory=Lima, *, prog=None):
    args = arguments(argv, prog or "python -m localci")
    if args.lima_home is not None:
        backend_factory = partial(backend_factory, home=args.lima_home)
    prev_term = None
    if args.action in {"compat", "batch", "attest", "run", "resume"}:
        def _on_sigterm(_signum, _frame):
            raise SystemExit(143)
        prev_term = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        if args.action == "compat":
            result, code = compat_cli.dispatch(args, backend_factory)
            emit(result)
            return code
        if args.action == "batch":
            result, code = batch.dispatch(args, backend_factory)
            emit(result)
            return code
        if args.action == "config":
            emit(project_config.dispatch(args))
            return 0
        if args.action == "attest":
            decision, code = attestation.dispatch(args, backend_factory)
            emit(decision)
            return code
        if args.action == "publish-check":
            emit(publisher.dispatch(args))
            return 0
        if args.action == "cache":
            emit(resources.dispatch(args, backend_factory))
            return 0
        if args.action == "vm":
            result, code = onboarding.dispatch(args)
            emit(result)
            return code
        if args.action == "mcp":
            return mcp_server.dispatch(args, backend_factory)
        if args.action == "doctor":
            runtime = backend_factory()
            value = runtime.verify()
            emit({"diagnostic_only": True, "backend_sha256": runtime.fingerprint, **value})
            return 0
        if args.action in {"run", "resume"} and not args.trusted_code:
            raise Refused("TRUSTED_CODE_CONFIRMATION_REQUIRED")
        prove(args.repo, args.sha, args.base)
        raw = workflow_bytes(args.repo, args.sha, args.workflow)
        plan = parse(raw)
        for job in plan.jobs:
            # Enforce SSH command size before any workflow can start.
            workload(job, "0" * 32)
        with snapshot(args.repo, args.sha, args.base, args.workflow, raw) as (source, archive_sha):
            keys = {"sha": args.sha, "base": args.base, "workflow": args.workflow,
                    "workflow_sha256": digest(raw), "source_sha256": archive_sha,
                    "runner_sha256": runner_digest(), "plan_sha256": exact_plan_id(plan)}
            if args.action == "plan":
                emit({"identity_without_runtime": keys, **plan.document()})
                return 0
            if args.action == "inspect":
                # Offline: the exact source and current engine must match; backend is recorded.
                checked, rows, logs = verify(args.receipt, plan, keys, args.allow_partial)
                if args.export is not None:
                    export_verified(args.export, checked, rows, logs)
                    verify(args.export, plan, keys, args.allow_partial)
                if args.json:
                    emit(checked)
                else:
                    show(args.receipt, args.sha, rows, checked["complete"])
                return 0 if checked["complete"] and all(r["status"] == "pass" for r in rows.values()) else 1
            if args.out.exists() or args.out.is_symlink():
                raise Refused("OUTPUT_EXISTS: choose a new directory")
            backend = backend_factory()
            with backend.lease() as finish:
                keys["backend_sha256"] = backend.fingerprint
                previous = None
                if args.action == "resume":
                    try:
                        previous = verify(args.receipt, plan, keys, allow_partial=True)
                    except (Refused, OSError):
                        # No workflow started. Incompatible input doesn't make the VM dirty.
                        finish.append(True)
                        raise
                attempt = uuid.uuid4().hex
                try:
                    args.out.mkdir(mode=0o700)
                except OSError:
                    finish.append(True)
                    raise
                rows, complete, infra = schedule(plan, args.out, keys, attempt, backend,
                                                  source, args.parallel, previous)
                # Revalidate host receipts as well as result count before returning any result.
                verify(args.out, plan, keys, allow_partial=not complete)
                if not infra:
                    finish.append(True)
            show(args.out, args.sha, rows, complete)
            if infra:
                print("Runtime interruption: the VM is not reusable until manual recovery.", file=sys.stderr)
                return 2
            return 0 if complete and all(r["status"] == "pass" for r in rows.values()) else 1
    except (Refused, OSError, subprocess.SubprocessError) as error:
        print(f"{prog or 'local-ci'}: {error}", file=sys.stderr)
        return 2
    finally:
        if prev_term is not None:
            signal.signal(signal.SIGTERM, prev_term)


def show(directory, sha, rows, complete):
    print(f"DIAGNOSTIC sha={sha} complete={str(complete).lower()} receipt={directory}")
    for jid, row in rows.items():
        reuse = " reused" if row["reused_from"] is not None else ""
        print(f"{jid}: {row['status']}{reuse} ({row['elapsed_ms']} ms)")


if __name__ == "__main__":
    # Git source and job evidence remain in its private run directory.
    os.umask(0o077)
    sys.exit(main())
