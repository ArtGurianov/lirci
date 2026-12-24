# LIRCI

Local, Isolated, Resumable CI with verifiable job provenance and Advisory integrations for GitHub, GitLab.com, and Bitbucket Cloud.

Run a supported GitHub Actions workflow against an exact local Git commit on Apple Silicon. Jobs execute in a dedicated, plain ARM64 Ubuntu VM managed by Lima. Private receipts let you resume successful jobs on the same commit and compatible runtime.

The runner is for trusted commits and diagnostic use. Workflows can control the guest Docker daemon, so review the full commit and its dependencies before using --trusted-code. The workflow parser refuses unsupported syntax.

Run and resume locally without a hosting account. Use [reviewed project workflows](docs/COMPAT-WORKFLOWS.md) for conditional jobs, job outputs and artifacts. [Attested resume](docs/ATTESTED-RESUME.md) lets a trusted operator reuse sealed job evidence under an explicit policy, with read-only `lirci attest preflight` checks before execution. LIRCI verifies the selected receipt chain before issuing a decision. AI coding agents can connect via the stdlib [MCP server](docs/MCP.md) (`lirci mcp`) to plan selective subgraphs, inspect receipts, read bounded failure logs, and run or resume diagnostic workflows behind an explicit two-key gate.

[Advisory publication](docs/ADVISORY-PUBLISH.md) supports GitHub Checks, GitLab.com external commit statuses, and Bitbucket Cloud build statuses. The publisher checks the current head and base before delivery. GitLab.com and Bitbucket Cloud support private same-repository requests. Required merge-gate enforcement remains experimental. See the [trust model](docs/TRUST.md) for what the receipts establish.

[Batch Review](docs/BATCH-REVIEW.md) verifies that an integration PR contains the ordered changes from multiple GitHub PRs and runs one diagnostic workflow on the combined head.

## Install with Homebrew

On Apple Silicon macOS, run these commands from a native arm64 shell.

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

## Run the synthetic demo

Clone the release to get the demo workflow and VM template. The commands below use the `lirci` executable installed by Homebrew.

```sh
git clone --branch "v$(lirci --version)" --depth 1 https://github.com/artgurianov/lirci.git lirci-demo
cd lirci-demo
```

From `lirci-demo`, [verify the Ubuntu image and provision the dedicated VM](docs/getting-started.md#verify-and-pin-ubuntu).

### Run the workflow and inspect the receipt

Run the five-job workflow from the same directory.

```sh
(
set -eu
lirci doctor
sha=$(git rev-parse HEAD)
lirci plan --repo . --sha "$sha" --workflow demo/workflow.yml
mkdir -p -m 700 .local-ci
receipt_root=$(mktemp -d .local-ci/demo.XXXXXX)
lirci run --repo . --sha "$sha" --workflow demo/workflow.yml \
  --out "$receipt_root/run" --trusted-code --parallel 2
lirci inspect --repo . --sha "$sha" --workflow demo/workflow.yml \
  --receipt "$receipt_root/run"
printf 'Receipt directory: %s\n' "$receipt_root/run"
)
```

All five jobs should pass, including the PostgreSQL query and both AMD64 build-and-run jobs. The receipt directory contains `results.json` and per-job logs. Try the [resume example](docs/getting-started.md#resume-an-expected-failure) to see how LIRCI reuses four successful jobs after a synthetic failure.

Use a new private output directory on every attempt. Exit code 0 indicates success, 1 indicates an unsuccessful workload or partial receipt, and 2 indicates a refusal or infrastructure failure. Upgrading LIRCI changes `runner_sha256`, so start a fresh run and update `execution.runner_sha256` in attestation policies after upgrading; existing Lima VM `backend_sha256` fingerprints remain compatible across unchanged VM configurations.

## Install from source

For a source installation, run these commands from a checkout using Python 3.11 or later. Then use the same `lirci` commands with the virtual environment active.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

## Autocomplete for `lirci.yml`

In VS Code, install the [Red Hat YAML extension](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml). Copy [`schemas/lirci.schema.json`](schemas/lirci.schema.json) into your project at that path. Add the comment below as the first line of your root `lirci.yml`. Editors using YAML Language Server resolve this relative path from the YAML file.

```yaml
# yaml-language-server: $schema=./schemas/lirci.schema.json
schema: 1
adapter: scripts/ci-local/lirci.json
profiles:
  default:
    parallel: 2
```

The schema suggests manifest keys and values such as `parallel: 1`, `2`, or `4`. For example, `parallel: 3` and an adapter path outside `scripts/ci-local/` are rejected. Keep the schema reference in the comment.

Run `lirci config validate` before committing. The CLI also checks the YAML itself, including duplicate keys, aliases, and the 64 KiB size limit. Write integer values without a decimal point, since JSON Schema treats `2.0` as an integer while LIRCI rejects that YAML value.

## Reference

- [Supported workflow syntax](docs/GRAMMAR.md)
- [Reviewed workflow adapters, optional project profiles, and sealed compatibility evidence](docs/COMPAT-WORKFLOWS.md)
- [Preload pinned images and Playwright](docs/RESOURCE-CACHE.md)
- [Attested resume and sealed job provenance](docs/ATTESTED-RESUME.md)
- [MCP server for AI coding agents](docs/MCP.md) · [Glama listing](https://glama.ai/mcp/servers/ArtGurianov/lirci)
- [VM trust model and interrupted-run recovery](docs/TRUST.md)
- [Offline fresh-run policy](docs/OFFLINE-ATTESTATION.md)
- [Advisory publisher setup](docs/ADVISORY-PUBLISH.md)
- [Synthetic demo inputs](demo/README.md)
- [Benchmark protocol](docs/BENCHMARK.md)

## License

[Apache License 2.0](LICENSE).
