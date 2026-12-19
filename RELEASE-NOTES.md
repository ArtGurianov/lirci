# LIRCI v0.5.0

Project configuration and CLI improvements for reviewed local workflows.

- The optional, versioned `lirci.yml` manifest selects an adapter and defines reusable execution profiles. All four `compat` commands accept `--manifest` and `--profile`.
- `lirci config validate` checks a local manifest. `lirci config show --resolved` shows effective settings and their sources. Execution reads the manifest from the exact reviewed launcher commit.
- Existing CLI invocations still work. Within a compatible runner build, `compat resume` accepts a receipt produced with equivalent explicit flags or manifest settings. Changing the runner digest requires a fresh run. v0.5.0 refuses receipts from earlier builds, including v0.4.0 and the release candidate, with `RECEIPT_IDENTITY_MISMATCH`.
- Attestation continues to use the trusted policy. GitHub, GitLab.com and Bitbucket Cloud integrations remain Advisory. Required merge-gate enforcement remains experimental.

## Install on Apple Silicon

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

If you already installed LIRCI from this tap, use `brew upgrade artgurianov/tap/lirci`. See the [Homebrew quickstart](https://github.com/ArtGurianov/lirci/blob/v0.5.0/README.md#run-the-synthetic-demo).

### Install from the wheel

With Python 3.11 or later, download all three files listed in `SHA256SUMS` to verify the complete asset set before installing.

- [Wheel](https://github.com/ArtGurianov/lirci/releases/download/v0.5.0/lirci-0.5.0-py3-none-any.whl)
- [Source archive](https://github.com/ArtGurianov/lirci/releases/download/v0.5.0/lirci-0.5.0.tar.gz)
- [Release notes](https://github.com/ArtGurianov/lirci/releases/download/v0.5.0/RELEASE-NOTES.md)
- [SHA256SUMS](https://github.com/ArtGurianov/lirci/releases/download/v0.5.0/SHA256SUMS)

```sh
shasum -a 256 -c SHA256SUMS
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./lirci-0.5.0-py3-none-any.whl
lirci --version
```

The Python package reports `0.5.0`. See [reviewed workflow configuration](https://github.com/ArtGurianov/lirci/blob/v0.5.0/docs/COMPAT-WORKFLOWS.md#optional-project-manifest) and [Lima setup](https://github.com/ArtGurianov/lirci/blob/v0.5.0/docs/getting-started.md#verify-and-pin-ubuntu).

## Limits

LIRCI retains up to 4 MiB of log output per job. A job that exceeds this limit is reported as an infrastructure failure and the run stops. The adapter's `compat` reuse allowlist is empty by default. Allow jobs explicitly after reviewing their inputs.
