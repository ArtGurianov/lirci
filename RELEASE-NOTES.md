# LIRCI v0.7.0

Agent-native local CI with verifiable job reuse: adds a stdlib MCP server for AI coding agents, guided VM onboarding with pinned GPG verification, persistent Rosetta binfmt registration, and read-only `attest preflight`.

- **Stdlib MCP server (`lirci mcp`)**: read-only and fail-closed by default. Scoped by operator `--allowed-repo`/`--default-repo` and `--allowed-root` allowlists with FD-anchored `O_NOFOLLOW` path checks, best-effort secret scrubbing across all responses, NDJSON and byte-exact `Content-Length` framing, and `--execution-timeout` process-group cleanup. Diagnostic `lirci_compat_run` and `lirci_compat_resume` require `--allow-execution` plus explicit allowlists; `attest run/resume/verify` and `publish-check` are intentionally not exposed. See [MCP server](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/MCP.md).
- **Guided VM onboarding (`lirci vm init`, `lirci vm status`)**: renders and validates hardened plain/Rosetta Lima configs from packaged templates inside the wheel, refuses to overwrite existing VMs (`VM_HOME_EXISTS`), and supports pinned detached GPG verification (`--verify-gpg` + `--gpg-fingerprint` + optional isolated `--gpg-keyring`). See [Getting started](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/getting-started.md).
- **Persistent Rosetta AMD64 binfmt**: mounts `vz-rosetta` via `/etc/fstab` and persists `/etc/binfmt.d/rosetta.conf` across VM reboots. `lirci doctor --json` reports `amd64_binfmt` (`"rosetta"` or `"qemu"`) and returns `LIMA_ROSETTA_BINFMT_DISABLED` if registration is missing.
- **Read-only `lirci attest preflight`**: advisory forecast (`advisory_only: true`) validating candidate, policy, plan, live VM generation, unconfigured adapter reuse warnings (`EMPTY_RESUME_INPUTS`, `PARTIAL_RESUME_INPUTS`), and exact `reusable_jobs` / `execute_jobs` for `--parent` without creating or mutating `intents.sqlite3` or consuming RunIntent authorization. See [Attested resume](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/ATTESTED-RESUME.md).
- **Upgrade note**: upgrading from `v0.6.0` changes `runner_sha256`, so start fresh runs and update `execution.runner_sha256` in attestation policies. Existing Lima VM `backend_sha256` fingerprints remain compatible across unchanged VM configurations. Required merge-gate enforcement remains experimental.

## Install

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

For an existing Homebrew installation, run `brew upgrade artgurianov/tap/lirci`. See [MCP server](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/MCP.md), [reviewed workflows](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/COMPAT-WORKFLOWS.md), and [Lima setup](https://github.com/ArtGurianov/lirci/blob/v0.7.0/docs/getting-started.md).

## Release assets

- [Wheel](https://github.com/ArtGurianov/lirci/releases/download/v0.7.0/lirci-0.7.0-py3-none-any.whl)
- [Source archive](https://github.com/ArtGurianov/lirci/releases/download/v0.7.0/lirci-0.7.0.tar.gz)
- [Release notes](https://github.com/ArtGurianov/lirci/releases/download/v0.7.0/RELEASE-NOTES.md)
- [SHA256SUMS](https://github.com/ArtGurianov/lirci/releases/download/v0.7.0/SHA256SUMS)
