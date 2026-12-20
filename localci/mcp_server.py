"""Stdlib-only JSON-RPC 2.0 Model Context Protocol (MCP) server for LIRCI.

Exposes read-only inspection/planning/preflight tools by default, scoped to
operator-provided `--allowed-repo` / `--default-repo` and `--allowed-root`
allowlists (fail-closed when omitted). Diagnostic `compat run` and `compat
resume` require operator server opt-in via `--allow-execution` plus explicit
allowlists. Passing `trusted_code: true` from a model is a call-contract check,
not independent operator approval, and MCP tool annotations are advisory only.
Attestation mutation (`attest run/resume/verify`) and status publishing
(`publish-check`) are intentionally not exposed to AI agents.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from types import SimpleNamespace

from . import __version__, attestation, compat_cli, project_config
from .backend import Lima
from .cases import Cases
from .model import Refused
from .receipt import verify

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
DEFAULT_LOG_LINES = 120
MAX_LOG_LINES = 500
DEFAULT_LOG_BYTES = 16 * 1024
MAX_LOG_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 1_048_576
MAX_RESPONSE_BYTES = 256 * 1024
DEFAULT_EXECUTION_TIMEOUT = 1800
MIN_EXECUTION_TIMEOUT = 5
MAX_EXECUTION_TIMEOUT = 14400

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$"),
    re.compile(r"^(?:[A-Za-z0-9+/=\s]{24,}\n)?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.MULTILINE),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
)


def add_arguments(parser):
    parser.add_argument(
        "--allow-execution",
        action="store_true",
        help="operator opt-in permitting diagnostic compat run/resume tool calls (requires --allowed-repo/--default-repo and --allowed-root)",
    )
    parser.add_argument(
        "--default-repo",
        type=Path,
        help="optional default repository path (also added to --allowed-repo)",
    )
    parser.add_argument(
        "--allowed-repo",
        action="append",
        type=Path,
        default=[],
        help="repeatable allowlist of operator-approved local Git repository roots",
    )
    parser.add_argument(
        "--allowed-root",
        action="append",
        type=Path,
        default=[],
        help="repeatable allowlist of operator-approved roots for receipt, output, and controller paths",
    )
    parser.add_argument(
        "--execution-timeout",
        type=int,
        default=DEFAULT_EXECUTION_TIMEOUT,
        help=f"maximum wall-clock seconds for compat run/resume ({MIN_EXECUTION_TIMEOUT}-{MAX_EXECUTION_TIMEOUT})",
    )


def _tool_definitions(*, allow_execution: bool) -> list[dict]:
    # MCP annotations are informational client hints, not an access-control mechanism.
    ro = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
    exec_ann = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}
    common_compat = {
        "repo": {"type": "string", "description": "Absolute path to an operator-allowed local Git repository."},
        "head": {"type": "string", "description": "Exact 40-character lowercase SHA-1 head commit."},
        "base": {"type": "string", "description": "Exact 40-character lowercase SHA-1 ancestor base commit."},
        "launcher": {"type": "string", "description": "Exact 40-character SHA-1 of the independently reviewed launcher commit."},
        "manifest": {"type": "string", "description": "Manifest YAML path in the launcher commit (e.g. 'lirci.yml'). Mutually exclusive with adapter."},
        "profile": {"type": "string", "description": "Optional execution profile declared in the manifest."},
        "adapter": {"type": "string", "description": "Explicit adapter path (e.g. 'scripts/ci-local/lirci.json'). Mutually exclusive with manifest."},
        "checkout": {"type": "string", "description": "Optional explicit 40-character integration checkout commit."},
        "base_ref": {"type": "string", "default": "main", "description": "Target branch name (default: 'main')."},
        "event": {"type": "string", "enum": ["pull_request", "push", "workflow_dispatch"], "default": "pull_request"},
        "jobs": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Optional list of YAML workflow job group IDs for selective Review (includes matrix cases and transitive needs).",
        },
    }
    exec_suffix = (
        "Operator opted in via --allow-execution; call must also set trusted_code=true."
        if allow_execution
        else "Disabled unless the operator started the server with --allow-execution."
    )
    return [
        {
            "name": "lirci_doctor",
            "description": "Probe the dedicated Lima VM and return runtime fingerprint, host_loopback, amd64_binfmt, and Docker info. Does not execute workflow jobs.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": ro,
        },
        {
            "name": "lirci_config_show",
            "description": "Resolve effective adapter, parallel slots, and resource settings from a reviewed launcher commit's lirci.yml manifest.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "Absolute path to an operator-allowed local Git repository."},
                    "launcher": {"type": "string", "description": "Exact 40-character launcher commit SHA."},
                    "manifest": {"type": "string", "default": "lirci.yml", "description": "Manifest YAML path in the launcher commit."},
                    "profile": {"type": "string", "description": "Optional profile name in the manifest."},
                    "parallel": {"type": "integer", "enum": [1, 2, 4], "description": "Optional parallel slot override."},
                },
                "required": ["launcher", "manifest"],
                "additionalProperties": False,
            },
            "annotations": ro,
        },
        {
            "name": "lirci_compat_plan",
            "description": "Compile a reviewed project workflow and return plan_sha256, expanded job IDs, dependencies, and reusable job groups. Supports selective --job Review via jobs[].",
            "inputSchema": {
                "type": "object",
                "properties": common_compat,
                "required": ["head", "base", "launcher"],
                "additionalProperties": False,
            },
            "annotations": ro,
        },
        {
            "name": "lirci_compat_inspect",
            "description": "Verify an existing diagnostic compat receipt directory offline and return per-job statuses, durations, reuse provenance, and failed step names.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "receipt": {"type": "string", "description": "Absolute path to the existing private receipt directory."},
                },
                "required": ["head", "base", "launcher", "receipt"],
                "additionalProperties": False,
            },
            "annotations": ro,
        },
        {
            "name": "lirci_job_log",
            "description": "Verify a compat receipt directory and read a bounded, best-effort secret-scrubbed tail of one verified job's log for failure diagnosis.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "receipt": {"type": "string", "description": "Absolute path to the existing private receipt directory."},
                    "job_id": {"type": "string", "description": "Exact expanded job ID (e.g. 'commerce-tests--02' or 'report')."},
                    "tail_lines": {"type": "integer", "minimum": 1, "maximum": MAX_LOG_LINES, "default": DEFAULT_LOG_LINES},
                    "max_bytes": {"type": "integer", "minimum": 256, "maximum": MAX_LOG_BYTES, "default": DEFAULT_LOG_BYTES},
                },
                "required": ["head", "base", "launcher", "receipt", "job_id"],
                "additionalProperties": False,
            },
            "annotations": ro,
        },
        {
            "name": "lirci_attest_preflight",
            "description": "Read-only advisory preflight check before Attest: validates policy, candidate, plan, VM readiness, unconfigured adapter reuse warnings, and exact reusable vs execute jobs for an optional parent seal. Does not authorize execution.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "Absolute path to an operator-allowed local Git repository."},
                    "policy": {"type": "string", "description": "Absolute path to the private policy JSON."},
                    "candidate": {"type": "string", "description": "Absolute path to the private candidate JSON."},
                    "state": {"type": "string", "description": "Absolute path to the private controller state directory."},
                    "parent": {"type": "string", "description": "Optional 64-hex sealed parent receipt SHA-256 to check resume eligibility."},
                    "offline": {"type": "boolean", "default": False, "description": "Skip live Lima VM doctor probe and run offline checks only."},
                },
                "required": ["policy", "candidate", "state"],
                "additionalProperties": False,
            },
            "annotations": ro,
        },
        {
            "name": "lirci_compat_run",
            "description": "Run a diagnostic reviewed workflow (full or selective jobs[]) inside the dedicated Lima VM. " + exec_suffix,
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "out": {"type": "string", "description": "New private output directory path (must not exist)."},
                    "parallel": {"type": "integer", "enum": [1, 2, 4], "description": "Optional parallel slot override."},
                    "trusted_code": {"type": "boolean", "description": "Call-contract confirmation flag (must be true; real authorization comes from operator server flags)."},
                },
                "required": ["head", "base", "launcher", "out", "trusted_code"],
                "additionalProperties": False,
            },
            "annotations": exec_ann,
        },
        {
            "name": "lirci_compat_resume",
            "description": "Resume a failed diagnostic compat receipt on the exact same commit and job selection, reusing allowed passing jobs. " + exec_suffix,
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "receipt": {"type": "string", "description": "Existing private receipt directory to resume from."},
                    "out": {"type": "string", "description": "New private output directory path (must not exist)."},
                    "parallel": {"type": "integer", "enum": [1, 2, 4], "description": "Optional parallel slot override."},
                    "trusted_code": {"type": "boolean", "description": "Call-contract confirmation flag (must be true; real authorization comes from operator server flags)."},
                },
                "required": ["head", "base", "launcher", "receipt", "out", "trusted_code"],
                "additionalProperties": False,
            },
            "annotations": exec_ann,
        },
    ]


def _require_str(params: dict, key: str, *, required: bool = True, default=None):
    value = params.get(key, default)
    if value is None:
        if required:
            raise Refused(f"MCP_MISSING_ARGUMENT: {key}")
        return None
    if type(value) is not str or not value or "\x00" in value:
        raise Refused(f"MCP_INVALID_ARGUMENT: {key}")
    return value


def _redact_secrets(text: str) -> tuple[str, bool]:
    redacted = False
    out = text
    for pattern in SECRET_PATTERNS:
        new_out, count = pattern.subn("[REDACTED]", out)
        if count:
            redacted = True
            out = new_out
    return out, redacted


def _redact_payload(obj):
    """Recursively apply best-effort secret scrubbing to all string values in a JSON payload."""
    if type(obj) is str:
        return _redact_secrets(obj)[0]
    if type(obj) is list:
        return [_redact_payload(item) for item in obj]
    if type(obj) is dict:
        return {k: _redact_payload(v) for k, v in obj.items()}
    return obj


def _walk_nofollow_from_root(root_real: Path, rel_parts: tuple[str, ...], *, key: str, must_exist: bool) -> Path:
    """Anchor on root_real and walk every path segment with O_DIRECTORY | O_NOFOLLOW."""
    try:
        cur_fd = os.open(root_real, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        raise Refused(f"MCP_ALLOWED_ROOT_UNAVAILABLE: {key}") from error
    try:
        if not rel_parts:
            return root_real
        for seg in rel_parts[:-1]:
            try:
                nxt_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError as error:
                raise Refused(f"MCP_PARENT_NOT_FOUND: {key}") from error
            except OSError as error:
                # ELOOP / ENOTDIR on symlink or non-directory component.
                try:
                    st = os.lstat(seg, dir_fd=cur_fd)
                    if stat.S_ISLNK(st.st_mode):
                        raise Refused(f"MCP_SYMLINK_REFUSED: {key}") from error
                except OSError:
                    pass
                raise Refused(f"MCP_PARENT_NOT_FOUND: {key}") from error
            os.close(cur_fd)
            cur_fd = nxt_fd

        leaf = rel_parts[-1]
        try:
            st = os.lstat(leaf, dir_fd=cur_fd)
        except FileNotFoundError as error:
            if must_exist:
                raise Refused(f"MCP_PATH_NOT_FOUND: {key}") from error
            return root_real.joinpath(*rel_parts)
        if stat.S_ISLNK(st.st_mode):
            raise Refused(f"MCP_SYMLINK_REFUSED: {key}")
        return root_real.joinpath(*rel_parts)
    finally:
        os.close(cur_fd)


def _validate_host_path(
    raw: str,
    *,
    key: str,
    must_exist: bool,
    allowed_root_pairs: tuple[tuple[Path, Path], ...],
    lima_home: Path | None = None,
) -> Path:
    if "\x00" in raw:
        raise Refused(f"MCP_INVALID_ARGUMENT: {key}")
    if not allowed_root_pairs:
        raise Refused(f"MCP_ALLOWED_ROOT_REQUIRED: pass --allowed-root before using {key}")
    path = Path(raw)
    if ".." in path.parts:
        raise Refused(f"MCP_PATH_TRAVERSAL_REFUSED: {key}")
    if not path.is_absolute():
        raise Refused(f"MCP_ABSOLUTE_PATH_REQUIRED: {key}")

    matched_real = None
    rel_parts = None
    for raw_root, real_root in allowed_root_pairs:
        if path == raw_root or path.is_relative_to(raw_root):
            matched_real = real_root
            rel_parts = path.relative_to(raw_root).parts
            break
        if path == real_root or path.is_relative_to(real_root):
            matched_real = real_root
            rel_parts = path.relative_to(real_root).parts
            break
    if matched_real is None:
        # Still distinguish direct symlink targets outside root for explicitness if present.
        if os.path.lexists(path) and path.is_symlink():
            raise Refused(f"MCP_SYMLINK_REFUSED: {key}")
        raise Refused(f"MCP_PATH_OUTSIDE_ALLOWED_ROOT: {key}")

    resolved = _walk_nofollow_from_root(matched_real, rel_parts, key=key, must_exist=must_exist)
    if lima_home is not None:
        real_lima = Path(os.path.realpath(lima_home))
        if resolved == real_lima or resolved.is_relative_to(real_lima):
            raise Refused(f"MCP_PATH_INSIDE_LIMA_HOME: {key}")
    return resolved


def _summarize_compat(result: dict, exit_code: int) -> dict:
    receipt = result["receipt"]
    cases = result.get("cases", {})
    summary_rows = []
    for row in receipt["results"]:
        jid = row["job"]
        detail = cases.get(jid, {})
        failed_steps = [s["step"] for s in detail.get("steps", []) if s.get("status") == "fail"]
        summary_rows.append({
            "job": jid,
            "status": row["status"],
            "code": row["code"],
            "elapsed_ms": row["elapsed_ms"],
            "reused_from": row["reused_from"],
            "failed_steps": failed_steps,
            "outputs": detail.get("outputs", {}),
        })
    return {
        "exit_code": exit_code,
        "complete": receipt["complete"],
        "attempt": receipt["attempt"],
        "identity": receipt["identity"],
        "jobs": summary_rows,
    }


def _compat_cli_argv(args: SimpleNamespace, *, lima_home: Path | None) -> list[str]:
    argv = [sys.executable, "-m", "localci"]
    if lima_home is not None:
        argv += ["--lima-home", str(lima_home)]
    argv += [
        "compat", args.compat_action,
        "--repo", str(args.repo),
        "--head", args.head,
        "--base", args.base,
        "--launcher", args.launcher,
        "--base-ref", args.base_ref,
        "--event", args.event,
    ]
    if args.checkout:
        argv += ["--checkout", args.checkout]
    if args.manifest:
        argv += ["--manifest", args.manifest]
    if args.profile:
        argv += ["--profile", args.profile]
    if args.adapter:
        argv += ["--adapter", args.adapter]
    for job in args.job:
        argv += ["--job", job]
    if args.receipt is not None:
        argv += ["--receipt", str(args.receipt)]
    if args.out is not None:
        argv += ["--out", str(args.out)]
    if args.parallel is not None:
        argv += ["--parallel", str(args.parallel)]
    if args.trusted_code:
        argv.append("--trusted-code")
    return argv


def _terminate_process_group(proc: subprocess.Popen, grace_seconds: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass


class MCPServer:
    def __init__(
        self,
        backend_factory,
        *,
        allow_execution: bool = False,
        default_repo: Path | None = None,
        allowed_repos: tuple[Path, ...] = (),
        allowed_roots: tuple[Path, ...] = (),
        execution_timeout: int = DEFAULT_EXECUTION_TIMEOUT,
        lima_home: Path | None = None,
        subprocess_execution: bool = False,
    ):
        if type(execution_timeout) is not int or not MIN_EXECUTION_TIMEOUT <= execution_timeout <= MAX_EXECUTION_TIMEOUT:
            raise Refused(
                f"MCP_INVALID_EXECUTION_TIMEOUT: choose {MIN_EXECUTION_TIMEOUT} to {MAX_EXECUTION_TIMEOUT} seconds"
            )
        self.backend_factory = backend_factory
        self.allow_execution = allow_execution
        self.default_repo = Path(os.path.realpath(default_repo)) if default_repo is not None else None
        repos = [Path(os.path.realpath(r)) for r in allowed_repos]
        if self.default_repo is not None and self.default_repo not in repos:
            repos.append(self.default_repo)
        self.allowed_repos = tuple(repos)
        self._allowed_root_pairs = tuple((Path(r), Path(os.path.realpath(r))) for r in allowed_roots)
        self.allowed_roots = tuple(pair[1] for pair in self._allowed_root_pairs)
        if self.allow_execution and (not self.allowed_repos or not self.allowed_roots):
            raise Refused(
                "MCP_ALLOWLIST_REQUIRED: --allow-execution requires --allowed-repo/--default-repo and --allowed-root"
            )
        self.execution_timeout = execution_timeout
        self.lima_home = lima_home
        self.subprocess_execution = subprocess_execution
        self.protocol_version = PROTOCOL_VERSION
        self._active_proc: subprocess.Popen | None = None

    def _repo_path(self, params: dict) -> Path:
        if not self.allowed_repos:
            raise Refused("MCP_ALLOWED_REPO_REQUIRED: pass --allowed-repo or --default-repo")
        raw = params.get("repo")
        if raw is None:
            if self.default_repo is None:
                raise Refused("MCP_MISSING_ARGUMENT: repo")
            resolved = self.default_repo
        else:
            if type(raw) is not str or not raw or "\x00" in raw:
                raise Refused("MCP_INVALID_ARGUMENT: repo")
            path = Path(raw)
            if ".." in path.parts:
                raise Refused("MCP_PATH_TRAVERSAL_REFUSED: repo")
            if not path.is_absolute():
                raise Refused("MCP_ABSOLUTE_PATH_REQUIRED: repo")
            if os.path.lexists(path) and path.is_symlink():
                raise Refused("MCP_SYMLINK_REFUSED: repo")
            resolved = Path(os.path.realpath(path))
        if resolved not in self.allowed_repos:
            raise Refused("MCP_REPO_NOT_ALLOWED")
        return resolved

    def _compat_args(self, params: dict, action: str) -> SimpleNamespace:
        jobs = params.get("jobs", [])
        if type(jobs) is not list or any(type(item) is not str or not item or "\x00" in item for item in jobs):
            raise Refused("MCP_INVALID_ARGUMENT: jobs")
        parallel = params.get("parallel")
        if parallel is not None and (type(parallel) is not int or parallel not in {1, 2, 4}):
            raise Refused("MCP_INVALID_ARGUMENT: parallel")
        event = params.get("event", "pull_request")
        if event not in {"pull_request", "push", "workflow_dispatch"}:
            raise Refused("MCP_INVALID_ARGUMENT: event")
        base_ref = _require_str(params, "base_ref", required=False, default="main")
        receipt_raw = _require_str(params, "receipt", required=action in {"inspect", "resume"})
        out_raw = _require_str(params, "out", required=action in {"run", "resume"})
        receipt = (
            _validate_host_path(
                receipt_raw, key="receipt", must_exist=True,
                allowed_root_pairs=self._allowed_root_pairs, lima_home=self.lima_home,
            )
            if receipt_raw is not None else None
        )
        out = (
            _validate_host_path(
                out_raw, key="out", must_exist=False,
                allowed_root_pairs=self._allowed_root_pairs, lima_home=self.lima_home,
            )
            if out_raw is not None else None
        )
        trusted = params.get("trusted_code", False)
        if type(trusted) is not bool:
            raise Refused("MCP_INVALID_ARGUMENT: trusted_code")
        return SimpleNamespace(
            compat_action=action,
            repo=self._repo_path(params),
            head=_require_str(params, "head"),
            base=_require_str(params, "base"),
            checkout=_require_str(params, "checkout", required=False),
            launcher=_require_str(params, "launcher"),
            adapter=_require_str(params, "adapter", required=False),
            manifest=_require_str(params, "manifest", required=False),
            profile=_require_str(params, "profile", required=False),
            base_ref=base_ref,
            event=event,
            job=list(jobs),
            parallel=parallel,
            trusted_code=trusted,
            receipt=receipt,
            out=out,
        )

    def _run_compat_subprocess(self, args: SimpleNamespace) -> tuple[dict, int]:
        argv = _compat_cli_argv(args, lima_home=self.lima_home)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self._active_proc = proc
        try:
            stdout, stderr = proc.communicate(timeout=self.execution_timeout)
        except subprocess.TimeoutExpired as error:
            _terminate_process_group(proc)
            raise Refused(
                f"MCP_EXECUTION_TIMEOUT: exceeded {self.execution_timeout}s; terminated child process group "
                "(VM may be marked interrupted and require documented recovery)"
            ) from error
        except BaseException:
            _terminate_process_group(proc)
            raise
        finally:
            self._active_proc = None

        code = proc.returncode
        if not stdout.strip():
            detail = stderr.strip() or f"exit {code}"
            raise Refused(detail)
        try:
            result = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise Refused(f"MCP_SUBPROCESS_INVALID_OUTPUT: {stderr.strip() or error}") from error
        return result, code

    def call_tool(self, name: str, params: dict) -> tuple[dict, bool]:
        if type(params) is not dict:
            raise Refused("MCP_INVALID_ARGUMENT: arguments must be a JSON object")

        if name == "lirci_doctor":
            runtime = self.backend_factory()
            value = runtime.verify()
            return {"diagnostic_only": True, "backend_sha256": runtime.fingerprint, **value}, False

        if name == "lirci_config_show":
            parallel = params.get("parallel")
            if parallel is not None and (type(parallel) is not int or parallel not in {1, 2, 4}):
                raise Refused("MCP_INVALID_ARGUMENT: parallel")
            args = SimpleNamespace(
                config_action="show",
                resolved=True,
                repo=self._repo_path(params),
                launcher=_require_str(params, "launcher"),
                manifest=_require_str(params, "manifest"),
                profile=_require_str(params, "profile", required=False),
                parallel=parallel,
            )
            return project_config.dispatch(args), False

        if name == "lirci_compat_plan":
            args = self._compat_args(params, "plan")
            result, _ = compat_cli.dispatch(args, self.backend_factory)
            return {
                "identity_without_runtime": result["identity_without_runtime"],
                "launcher": result["launcher"],
                "adapter_sha256": result["adapter_sha256"],
                "reuse": result["reuse"],
                "jobs": [{"id": j["id"], "job": j["job"], "needs": j["needs"]} for j in result["jobs"]],
            }, False

        if name == "lirci_compat_inspect":
            args = self._compat_args(params, "inspect")
            result, code = compat_cli.dispatch(args, self.backend_factory)
            return _summarize_compat(result, code), False

        if name == "lirci_job_log":
            args = self._compat_args(params, "inspect")
            job_id = _require_str(params, "job_id")
            if "/" in job_id or "\\" in job_id or ".." in job_id:
                raise Refused("MCP_INVALID_ARGUMENT: job_id")
            tail_lines = params.get("tail_lines", DEFAULT_LOG_LINES)
            max_bytes = params.get("max_bytes", DEFAULT_LOG_BYTES)
            if type(tail_lines) is not int or not 1 <= tail_lines <= MAX_LOG_LINES:
                raise Refused("MCP_INVALID_ARGUMENT: tail_lines")
            if type(max_bytes) is not int or not 256 <= max_bytes <= MAX_LOG_BYTES:
                raise Refused("MCP_INVALID_ARGUMENT: max_bytes")
            settings = project_config.resolve(args)["settings"]
            args.adapter = settings["adapter"]["value"]
            _, compiled, identity, _, plan = compat_cli.prepare(args, selected_jobs=args.job)
            evidence = Cases(compiled, args.receipt, reuse=compiled["reuse"])
            _, rows, logs = verify(args.receipt, plan, identity, allow_partial=True, case_driver=evidence)
            if job_id not in rows:
                raise Refused(f"MCP_UNKNOWN_JOB_ID: {job_id}")
            raw = logs.get(job_id) or b""
            total_bytes = len(raw)
            # Redact full decoded log before slicing so multi-line PEM blocks cannot split across tail bounds.
            full_text, redacted = _redact_secrets(raw.decode("utf-8", errors="replace"))
            encoded_scrubbed = full_text.encode("utf-8")
            truncated_bytes = len(encoded_scrubbed) > max_bytes
            sliced_text = (
                encoded_scrubbed[-max_bytes:].decode("utf-8", errors="replace")
                if truncated_bytes else full_text
            )
            lines = sliced_text.splitlines()
            truncated_lines = len(lines) > tail_lines
            tail = "\n".join(lines[-tail_lines:])
            row = rows[job_id]
            return {
                "job": job_id,
                "status": row["status"],
                "code": row["code"],
                "reused_from": row["reused_from"],
                "total_bytes": total_bytes,
                "truncated": truncated_bytes or truncated_lines,
                "redacted": redacted,
                "log_tail": tail,
            }, False

        if name == "lirci_attest_preflight":
            offline = params.get("offline", False)
            if type(offline) is not bool:
                raise Refused("MCP_INVALID_ARGUMENT: offline")
            parent = _require_str(params, "parent", required=False)
            policy = _validate_host_path(
                _require_str(params, "policy"), key="policy", must_exist=True,
                allowed_root_pairs=self._allowed_root_pairs, lima_home=self.lima_home,
            )
            candidate = _validate_host_path(
                _require_str(params, "candidate"), key="candidate", must_exist=True,
                allowed_root_pairs=self._allowed_root_pairs, lima_home=self.lima_home,
            )
            state = _validate_host_path(
                _require_str(params, "state"), key="state", must_exist=True,
                allowed_root_pairs=self._allowed_root_pairs, lima_home=self.lima_home,
            )
            args = SimpleNamespace(
                attest_action="preflight",
                repo=self._repo_path(params),
                policy=policy,
                candidate=candidate,
                state=state,
                parent=parent,
                offline=offline,
            )
            result, _ = attestation.dispatch(args, self.backend_factory)
            return result, False

        if name in {"lirci_compat_run", "lirci_compat_resume"}:
            if not self.allow_execution:
                raise Refused("MCP_EXECUTION_DISABLED: restart `lirci mcp --allow-execution` to permit diagnostic runs")
            action = "run" if name == "lirci_compat_run" else "resume"
            args = self._compat_args(params, action)
            if not args.trusted_code:
                raise Refused("TRUSTED_CODE_CONFIRMATION_REQUIRED")
            if self.subprocess_execution:
                result, code = self._run_compat_subprocess(args)
            else:
                result, code = compat_cli.dispatch(args, self.backend_factory)
            return _summarize_compat(result, code), code == 2

        raise Refused(f"MCP_UNKNOWN_TOOL: {name}")

    def handle_message(self, message: dict) -> dict | None:
        if type(message) is not dict or message.get("jsonrpc") != "2.0" or type(message.get("method")) is not str:
            return _error(None, -32600, "Invalid Request")
        method = message["method"]
        is_notification = "id" not in message
        msg_id = message.get("id")
        if not is_notification and (isinstance(msg_id, bool) or not isinstance(msg_id, (str, int, type(None)))):
            return _error(None, -32600, "Invalid Request: invalid id type")

        # JSON-RPC 2.0 §4.1: notifications MUST NOT receive a response.
        if is_notification or method.startswith("notifications/"):
            return None

        if method == "ping":
            return _result(msg_id, {})
        if method == "initialize":
            params = message.get("params") or {}
            requested = params.get("protocolVersion", PROTOCOL_VERSION) if isinstance(params, dict) else PROTOCOL_VERSION
            negotiated = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
            self.protocol_version = negotiated
            return _result(msg_id, {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lirci", "version": __version__},
            })
        if method == "tools/list":
            return _result(msg_id, {"tools": _tool_definitions(allow_execution=self.allow_execution)})
        if method == "tools/call":
            params = message.get("params")
            if type(params) is not dict or type(params.get("name")) is not str:
                return _error(msg_id, -32602, "Invalid params: expected tool name")
            tool_name = params["name"]
            tool_args = params.get("arguments")
            if tool_args is None:
                tool_args = {}
            try:
                payload, is_error = self.call_tool(tool_name, tool_args)
            except (Refused, OSError, subprocess.SubprocessError) as error:
                payload = {"error": str(error)}
                is_error = True
            except Exception as error:
                return _error(msg_id, -32603, _redact_secrets(f"Internal error: {type(error).__name__}: {error}")[0])
            payload = _redact_payload(payload)
            serialized = json.dumps(payload, indent=2, ensure_ascii=True)
            if len(serialized.encode("utf-8")) > MAX_RESPONSE_BYTES:
                payload = {"error": "MCP_RESPONSE_TOO_LARGE", "limit_bytes": MAX_RESPONSE_BYTES}
                serialized = json.dumps(payload, indent=2, ensure_ascii=True)
                is_error = True
            tool_result = {
                "content": [{"type": "text", "text": serialized}],
                "isError": is_error,
            }
            if not is_error and self.protocol_version >= "2025-06-18":
                tool_result["structuredContent"] = payload
            return _result(msg_id, tool_result)
        return _error(msg_id, -32601, f"Method not found: {method}")

    def _drain_bytes(self, reader, remaining: int) -> None:
        while remaining > 0:
            chunk = reader.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _read_next_raw(self, reader) -> tuple[bytes | None, bool, str | None]:
        """Read one JSON-RPC message (NDJSON or RFC-style Content-Length headers) using exact UTF-8 bytes."""
        while True:
            line = reader.readline(MAX_REQUEST_BYTES + 1)
            if not line:
                return None, False, None
            if len(line) > MAX_REQUEST_BYTES and not line.endswith(b"\n"):
                while True:
                    chunk = reader.readline(65536)
                    if not chunk or chunk.endswith(b"\n"):
                        break
                return b"", False, "Request exceeds maximum allowed size"
            stripped = line.strip()
            if not stripped:
                continue
            # Detect header-framed message (Content-Length or Content-Type first header).
            if b":" in stripped and not stripped.startswith(b"{") and not stripped.startswith(b"["):
                headers = {}
                cur = stripped
                header_bytes = len(line)
                invalid_header = False
                while True:
                    if b":" not in cur:
                        invalid_header = True
                    else:
                        k, v = cur.split(b":", 1)
                        headers[k.strip().lower()] = v.strip()
                    nxt = reader.readline(4096)
                    if not nxt or nxt in (b"\r\n", b"\n"):
                        break
                    header_bytes += len(nxt)
                    if header_bytes > 16384:
                        return b"", True, "Header block exceeds maximum allowed size"
                    cur = nxt.strip()
                if invalid_header or b"content-length" not in headers:
                    return b"", True, "Invalid Content-Length header"
                try:
                    length = int(headers[b"content-length"].decode("ascii"))
                except (ValueError, UnicodeDecodeError):
                    return b"", True, "Invalid Content-Length header"
                if length < 0 or length > MAX_REQUEST_BYTES:
                    if length > 0:
                        self._drain_bytes(reader, length)
                    return b"", True, "Request exceeds maximum allowed size"
                body = reader.read(length)
                if len(body) < length:
                    return None, True, None
                return body, True, None
            return stripped, False, None

    def serve(self, stdin=None, stdout=None) -> int:
        if stdin is None:
            reader = sys.stdin.buffer
        elif isinstance(stdin, io.TextIOBase):
            reader = io.BytesIO(stdin.read().encode("utf-8"))
        else:
            reader = stdin

        text_writer = False
        if stdout is None:
            writer = sys.stdout.buffer
        elif isinstance(stdout, io.TextIOBase):
            writer = stdout
            text_writer = True
        else:
            writer = stdout

        while True:
            raw, framed, frame_error = self._read_next_raw(reader)
            if raw is None:
                break
            if frame_error is not None:
                response = _error(None, -32600, frame_error)
            else:
                try:
                    message = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    response = _error(None, -32700, "Parse error")
                else:
                    response = self.handle_message(message)
            if response is not None:
                encoded = json.dumps(response, separators=(",", ":"), ensure_ascii=True)
                payload_bytes = encoded.encode("utf-8")
                if framed:
                    out_bytes = f"Content-Length: {len(payload_bytes)}\r\n\r\n".encode("ascii") + payload_bytes
                else:
                    out_bytes = payload_bytes + b"\n"
                if text_writer:
                    writer.write(out_bytes.decode("utf-8"))
                else:
                    writer.write(out_bytes)
                writer.flush()
        return 0


def _result(msg_id, payload: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": payload}


def _error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def dispatch(args, backend_factory) -> int:
    os.umask(0o077)
    is_real_lima = backend_factory is Lima or getattr(backend_factory, "func", None) is Lima
    server = MCPServer(
        backend_factory,
        allow_execution=args.allow_execution,
        default_repo=args.default_repo,
        allowed_repos=tuple(args.allowed_repo or ()),
        allowed_roots=tuple(args.allowed_root or ()),
        execution_timeout=args.execution_timeout,
        lima_home=getattr(args, "lima_home", None),
        subprocess_execution=is_real_lima,
    )

    def _on_signal(_signum, _frame):
        if server._active_proc is not None:
            _terminate_process_group(server._active_proc)
        raise SystemExit(0)

    prev_term = signal.signal(signal.SIGTERM, _on_signal)
    prev_int = signal.signal(signal.SIGINT, _on_signal)
    try:
        return server.serve()
    except SystemExit:
        return 0
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
