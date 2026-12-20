# LIRCI MCP Server (AI Coding Agents)

`lirci mcp` runs a stdlib-only JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio so AI coding agents (Claude Code, Cursor, Codex, OpenCode, Antigravity, etc.) can plan selective `--job` Review subgraphs, inspect verified receipts, read bounded failure logs, run read-only `attest preflight`, and — when explicitly permitted by the operator — execute or resume diagnostic `compat` runs.

## Security model

- **Read-only and fail-closed by default.** Without `--allow-execution`, execution tools (`lirci_compat_run`, `lirci_compat_resume`) fail closed with `MCP_EXECUTION_DISABLED`. Repository- and path-taking tools also fail closed unless scoped by operator `--allowed-repo` / `--default-repo` and `--allowed-root` flags.
- **Operator-controlled trust boundary.** Starting the server with `--allow-execution` requires both `--allowed-repo`/`--default-repo` and `--allowed-root` (`MCP_ALLOWLIST_REQUIRED`). Passing `"trusted_code": true` from a model is a call-contract check, **not** an independent operator confirmation. MCP tool `annotations` are informational client hints and are not an access-control mechanism.
- **Repository and path scoping.** Host paths (`receipt`, `out`, `policy`, `candidate`, `state`) are anchored on an operator `--allowed-root` and validated segment-by-segment with `O_DIRECTORY | O_NOFOLLOW`. Path traversal (`..`), NUL bytes, relative paths, symlinks, and paths inside `--lima-home` (`MCP_PATH_INSIDE_LIMA_HOME`) are refused. Keep `--lima-home` outside `--allowed-root`.
- **No attestation mutation or status publishing.** `attest run`, `attest resume`, `attest verify`, and `publish-check` are intentionally not exposed to AI agents. Agents can only call read-only, advisory `lirci_attest_preflight`.
- **Bounded, integrity-checked, best-effort scrubbed responses.** `lirci_job_log` verifies the receipt via LIRCI's offline verifier before returning a bounded tail (default 120 lines / 16 KiB, max 500 lines / 64 KiB). Best-effort regex scrubbing is applied across all MCP responses (including error strings and outputs) to mask common token and PEM private-key patterns; regex scrubbing is defense-in-depth and does **not** guarantee complete secret prevention — never store or echo production credentials in CI logs.
- **Size and time limits.** Incoming JSON-RPC messages (NDJSON or `Content-Length` framed) are capped at 1 MiB, tool responses at 256 KiB, and execution tools run in an isolated process group bounded by `--execution-timeout` (default 1800 s) with `SIGTERM` → `SIGKILL` cleanup. If forced termination interrupts a running job before guest cleanup is confirmed, LIRCI preserves the VM `interrupted` marker (fail-closed) and requires the documented VM recovery procedure before further runs.

## Client configuration

Read-only mode (recommended default — keep `--lima-home` separate from `--allowed-root`):

```json
{
  "mcpServers": {
    "lirci": {
      "command": "/opt/homebrew/bin/lirci",
      "args": [
        "--lima-home", "/Users/you/.config/my-project-ci/lima",
        "mcp",
        "--default-repo", "/Users/you/Projects/my-project",
        "--allowed-root", "/Users/you/.config/my-project-ci/receipts",
        "--allowed-root", "/Users/you/.config/my-project-ci/controller"
      ]
    }
  }
}
```

Diagnostic execution mode (trusted local commits only):

```json
{
  "mcpServers": {
    "lirci": {
      "command": "/opt/homebrew/bin/lirci",
      "args": [
        "--lima-home", "/Users/you/.config/my-project-ci/lima",
        "mcp",
        "--allow-execution",
        "--default-repo", "/Users/you/Projects/my-project",
        "--allowed-root", "/Users/you/.config/my-project-ci/receipts",
        "--execution-timeout", "1800"
      ]
    }
  }
}
```

## Available tools

| Tool | Mode | Purpose |
| --- | --- | --- |
| `lirci_doctor` | Read-only | Probe dedicated Lima VM (`host_loopback`, `amd64_binfmt`, `backend_sha256`) |
| `lirci_config_show` | Read-only | Resolve `lirci.yml` manifest and profile from a reviewed launcher commit |
| `lirci_compat_plan` | Read-only | Compile full or selective (`jobs: [...]`) workflow graph and return `plan_sha256` |
| `lirci_compat_inspect` | Read-only | Verify a Review receipt and return per-job status, timings, reuse provenance, and failed steps |
| `lirci_job_log` | Read-only | Read a verified, bounded, best-effort scrubbed log tail for one job from a Review receipt |
| `lirci_attest_preflight` | Read-only | Advisory preflight: VM readiness, policy/plan match, unconfigured adapter reuse warnings, and parent resume eligibility |
| `lirci_compat_run` | Requires `--allow-execution` + allowlists | Run diagnostic full or selective `compat run` into a new private `--out` directory |
| `lirci_compat_resume` | Requires `--allow-execution` + allowlists | Resume a failed diagnostic `compat` receipt on the exact same commit and selection |
