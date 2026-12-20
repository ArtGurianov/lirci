"""Stdlib-only JSON-RPC 2.0 Model Context Protocol (MCP) server for LIRCI.

Exposes read-only inspection/planning/preflight tools by default. Diagnostic
`compat run` and `compat resume` require starting the server explicitly with
`--allow-execution` AND passing `trusted_code: true` per call. Attestation
mutation (`attest run/resume/verify`) and status publishing (`publish-check`)
are intentionally not exposed to AI agents.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from . import __version__, attestation, compat_cli, project_config
from .cases import Cases
from .model import Refused
from .receipt import verify

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26"}
DEFAULT_LOG_LINES = 120
MAX_LOG_LINES = 500
DEFAULT_LOG_BYTES = 16 * 1024
MAX_LOG_BYTES = 64 * 1024


def add_arguments(parser):
    parser.add_argument(
        "--allow-execution",
        action="store_true",
        help="permit diagnostic compat run/resume tool calls when trusted_code=true is also set",
    )
    parser.add_argument(
        "--default-repo",
        type=Path,
        help="optional default repository path when omitted in tool calls",
    )


def _tool_definitions(*, allow_execution: bool) -> list[dict]:
    ro = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
    exec_ann = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}
    common_compat = {
        "repo": {"type": "string", "description": "Path to the local Git repository."},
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
    tools = [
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
                    "repo": {"type": "string", "description": "Path to the local Git repository."},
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
            "description": "Verify a compat receipt directory and read a bounded tail of one job's log for failure diagnosis.",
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
            "description": "Read-only preflight check before Attest: validates policy, candidate, plan, VM readiness, unconfigured adapter reuse warnings, and exact reusable vs execute jobs for an optional parent seal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "Path to the local Git repository."},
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
            "description": (
                "Run a diagnostic reviewed workflow (full or selective jobs[]) inside the dedicated Lima VM. "
                + ("Requires trusted_code=true." if allow_execution else "Disabled unless server was started with --allow-execution.")
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "out": {"type": "string", "description": "New private output directory path (must not exist)."},
                    "parallel": {"type": "integer", "enum": [1, 2, 4], "description": "Optional parallel slot override."},
                    "trusted_code": {"type": "boolean", "description": "Must be true to confirm the commit, workflow, and dependencies are trusted."},
                },
                "required": ["head", "base", "launcher", "out", "trusted_code"],
                "additionalProperties": False,
            },
            "annotations": exec_ann,
        },
        {
            "name": "lirci_compat_resume",
            "description": (
                "Resume a failed diagnostic compat receipt on the exact same commit and job selection, reusing allowed passing jobs. "
                + ("Requires trusted_code=true." if allow_execution else "Disabled unless server was started with --allow-execution.")
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    **common_compat,
                    "receipt": {"type": "string", "description": "Existing private receipt directory to resume from."},
                    "out": {"type": "string", "description": "New private output directory path (must not exist)."},
                    "parallel": {"type": "integer", "enum": [1, 2, 4], "description": "Optional parallel slot override."},
                    "trusted_code": {"type": "boolean", "description": "Must be true to confirm the commit, workflow, and dependencies are trusted."},
                },
                "required": ["head", "base", "launcher", "receipt", "out", "trusted_code"],
                "additionalProperties": False,
            },
            "annotations": exec_ann,
        },
    ]
    return tools


def _require_str(params: dict, key: str, *, required: bool = True, default=None):
    value = params.get(key, default)
    if value is None:
        if required:
            raise Refused(f"MCP_MISSING_ARGUMENT: {key}")
        return None
    if type(value) is not str or not value:
        raise Refused(f"MCP_INVALID_ARGUMENT: {key}")
    return value


def _repo_path(params: dict, default_repo: Path | None) -> Path:
    raw = params.get("repo")
    if raw is None:
        if default_repo is None:
            raise Refused("MCP_MISSING_ARGUMENT: repo")
        return default_repo
    if type(raw) is not str or not raw:
        raise Refused("MCP_INVALID_ARGUMENT: repo")
    return Path(raw)


def _compat_args(params: dict, action: str, default_repo: Path | None) -> SimpleNamespace:
    jobs = params.get("jobs", [])
    if type(jobs) is not list or any(type(item) is not str for item in jobs):
        raise Refused("MCP_INVALID_ARGUMENT: jobs")
    parallel = params.get("parallel")
    if parallel is not None and (type(parallel) is not int or parallel not in {1, 2, 4}):
        raise Refused("MCP_INVALID_ARGUMENT: parallel")
    event = params.get("event", "pull_request")
    if event not in {"pull_request", "push", "workflow_dispatch"}:
        raise Refused("MCP_INVALID_ARGUMENT: event")
    base_ref = _require_str(params, "base_ref", required=False, default="main")
    receipt = _require_str(params, "receipt", required=action in {"inspect", "resume"})
    out = _require_str(params, "out", required=action in {"run", "resume"})
    trusted = params.get("trusted_code", False)
    if type(trusted) is not bool:
        raise Refused("MCP_INVALID_ARGUMENT: trusted_code")
    return SimpleNamespace(
        compat_action=action,
        repo=_repo_path(params, default_repo),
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
        receipt=Path(receipt) if receipt is not None else None,
        out=Path(out) if out is not None else None,
    )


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


class MCPServer:
    def __init__(self, backend_factory, *, allow_execution: bool = False, default_repo: Path | None = None):
        self.backend_factory = backend_factory
        self.allow_execution = allow_execution
        self.default_repo = default_repo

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
                repo=_repo_path(params, self.default_repo),
                launcher=_require_str(params, "launcher"),
                manifest=_require_str(params, "manifest"),
                profile=_require_str(params, "profile", required=False),
                parallel=parallel,
            )
            return project_config.dispatch(args), False

        if name == "lirci_compat_plan":
            args = _compat_args(params, "plan", self.default_repo)
            result, _ = compat_cli.dispatch(args, self.backend_factory)
            return {
                "identity_without_runtime": result["identity_without_runtime"],
                "launcher": result["launcher"],
                "adapter_sha256": result["adapter_sha256"],
                "reuse": result["reuse"],
                "jobs": [{"id": j["id"], "job": j["job"], "needs": j["needs"]} for j in result["jobs"]],
            }, False

        if name == "lirci_compat_inspect":
            args = _compat_args(params, "inspect", self.default_repo)
            result, code = compat_cli.dispatch(args, self.backend_factory)
            return _summarize_compat(result, code), False

        if name == "lirci_job_log":
            args = _compat_args(params, "inspect", self.default_repo)
            job_id = _require_str(params, "job_id")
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
            sliced = raw[-max_bytes:] if total_bytes > max_bytes else raw
            text = sliced.decode("utf-8", errors="replace")
            lines = text.splitlines()
            truncated_lines = len(lines) > tail_lines
            tail = "\n".join(lines[-tail_lines:])
            row = rows[job_id]
            return {
                "job": job_id,
                "status": row["status"],
                "code": row["code"],
                "reused_from": row["reused_from"],
                "total_bytes": total_bytes,
                "truncated": total_bytes > max_bytes or truncated_lines,
                "log_tail": tail,
            }, False

        if name == "lirci_attest_preflight":
            offline = params.get("offline", False)
            if type(offline) is not bool:
                raise Refused("MCP_INVALID_ARGUMENT: offline")
            parent = _require_str(params, "parent", required=False)
            args = SimpleNamespace(
                attest_action="preflight",
                repo=_repo_path(params, self.default_repo),
                policy=Path(_require_str(params, "policy")),
                candidate=Path(_require_str(params, "candidate")),
                state=Path(_require_str(params, "state")),
                parent=parent,
                offline=offline,
            )
            result, _ = attestation.dispatch(args, self.backend_factory)
            return result, False

        if name in {"lirci_compat_run", "lirci_compat_resume"}:
            if not self.allow_execution:
                raise Refused("MCP_EXECUTION_DISABLED: restart `lirci mcp --allow-execution` to permit diagnostic runs")
            action = "run" if name == "lirci_compat_run" else "resume"
            args = _compat_args(params, action, self.default_repo)
            result, code = compat_cli.dispatch(args, self.backend_factory)
            return _summarize_compat(result, code), code == 2

        raise Refused(f"MCP_UNKNOWN_TOOL: {name}")

    def handle_message(self, message: dict) -> dict | None:
        if type(message) is not dict or message.get("jsonrpc") != "2.0" or type(message.get("method")) is not str:
            return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")
        method = message["method"]
        msg_id = message.get("id")
        is_notification = "id" not in message

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return None if is_notification else _result(msg_id, {})
        if method == "initialize":
            params = message.get("params") or {}
            requested = params.get("protocolVersion", PROTOCOL_VERSION) if isinstance(params, dict) else PROTOCOL_VERSION
            negotiated = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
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
            return _result(msg_id, {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=True)}],
                "structuredContent": payload,
                "isError": is_error,
            })
        if is_notification:
            return None
        return _error(msg_id, -32601, f"Method not found: {method}")

    def serve(self, stdin=None, stdout=None) -> int:
        reader = sys.stdin if stdin is None else stdin
        writer = sys.stdout if stdout is None else stdout
        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response = _error(None, -32700, "Parse error")
            else:
                response = self.handle_message(message)
            if response is not None:
                writer.write(json.dumps(response, separators=(",", ":"), ensure_ascii=True) + "\n")
                writer.flush()
        return 0


def _result(msg_id, payload: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": payload}


def _error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def dispatch(args, backend_factory) -> int:
    os.umask(0o077)
    server = MCPServer(
        backend_factory,
        allow_execution=args.allow_execution,
        default_repo=args.default_repo,
    )
    return server.serve()
