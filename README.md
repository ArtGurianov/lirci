# LIRCI

Local, Isolated, Resumable CI.

Run a restricted GitHub Actions workflow against an exact local Git commit on Apple Silicon. Jobs execute in a dedicated, plain ARM64 Ubuntu VM managed by Lima. Private receipts let you resume successful jobs on the same commit and compatible runtime.

The runner is for trusted commits and diagnostic use. Workflows can control the guest Docker daemon, so review the full commit and its dependencies before using --trusted-code. The workflow parser refuses unsupported syntax.

## Run the synthetic demo

1. [Provision the dedicated VM](docs/getting-started.md).
2. In a checkout of this repository, create a Python virtual environment and install the command.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/lirci doctor
sha=$(git rev-parse HEAD)
mkdir -m 700 .local-ci
.venv/bin/lirci plan --repo . --sha "$sha" --workflow demo/workflow.yml
.venv/bin/lirci run --repo . --sha "$sha" --workflow demo/workflow.yml \
  --out .local-ci/first --trusted-code --parallel 2
```

The demo includes a PostgreSQL query and two AMD64 build-and-run jobs. To see the first failure and same-commit retry, follow the [resume example](docs/getting-started.md#resume-an-expected-failure).

Use a new private output directory on every attempt. Exit code 0 indicates success, 1 indicates an unsuccessful workload or partial receipt, and 2 indicates a refusal or infrastructure failure.

## Reference

- [Supported workflow syntax](docs/GRAMMAR.md)
- [VM trust model and interrupted-run recovery](docs/TRUST.md)
- [Synthetic demo inputs](demo/README.md)
- [Benchmark protocol](docs/BENCHMARK.md)

## License

[Apache License 2.0](LICENSE).
