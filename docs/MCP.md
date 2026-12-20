# LIRCI MCP Server (AI Coding Agents)

`lirci mcp` runs a stdlib-only JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio so AI coding agents (Claude Code, Cursor, Codex, Antigravity, etc.) can plan selective `--job` Review subgraphs, inspect verified receipts, read bounded failure logs, run read-only `attest preflight`, and — when explicitly permitted — execute or resume diagnostic `compat` runs.

## Security model

- **Read-only by default.** Without `--allow-execution`, execution tools (`lirci_compat_run`, `lirci_compat_resume`) fail closed with `MCP_EXECUTION_DISABLED`.
- **Two-key execution gate.** Running or resuming a diagnostic workflow via MCP requires BOTH starting the server with `--allow-execution` AND passing `"trusted_code": true` in the tool call.
- **No attestation mutation or status publishing.** `attest run`, `attest resume`, `attest verify`, and `publish-check` are intentionally not exposed to AI agents. Agents can only call read-only `lirci_attest_preflight`.
- **Bounded, integrity-checked logs.** `lirci_job_log` verifies the receipt via LIRCI's offline verifier before returning a bounded tail (default 120 lines / 16 KiB, max 500 lines / 64 KiB).

## Client configuration

Read-only mode (recommended default):

```json
{
  "mcpServers": {
    "lirci": {
      "command": "/opt/homebrew/bin/lirci",
      "args": ["--lima-home", "/Users/you/.config/my-project-ci/lima", "mcp", "--default-repo", "/Users/you/Projects/my-project"]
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
      "args": ["--lima-home", "/Users/you/.config/my-project-ci/lima", "mcp", "--allow-execution", "--default-repo", "/Users/you/Projects/my-project"]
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
| `lirci_job_log` | Read-only | Read a verified, bounded log tail for one job from a Review receipt |
| `lirci_attest_preflight` | Read-only | Inspect VM readiness, policy/plan match, unconfigured adapter reuse warnings, and parent resume eligibility |
| `lirci_compat_run` | Requires `--allow-execution` | Run diagnostic full or selective `compat run` into a new private `--out` directory |
| `lirci_compat_resume` | Requires `--allow-execution` | Resume a failed diagnostic `compat` receipt on the exact same commit and selection |
