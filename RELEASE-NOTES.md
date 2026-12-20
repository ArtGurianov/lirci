# LIRCI v0.6.0

Select the jobs you need for diagnostic Review and keep separate Lima environments for different projects.

- Use repeatable `--job JOB` with `lirci compat plan`, `run`, `inspect`, and `resume`. LIRCI adds transitive `needs` and every case of a selected matrix job. The full workflow is validated before selection. To inspect or resume a receipt, supply an equivalent selection.
- Pass `--lima-home /absolute/private/path` before the subcommand to select a dedicated Lima directory. The supplied Lima templates disable host loopback on Lima 2.3 or newer. Doctor reports the setting for profiles that declare it.
- Attestation continues to evaluate the full graph required by policy. Start a fresh run after upgrading because receipts are bound to the runner digest. Required merge-gate enforcement remains experimental.

## Install

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

For an existing Homebrew installation, run `brew upgrade artgurianov/tap/lirci`. See [reviewed workflows](https://github.com/ArtGurianov/lirci/blob/v0.6.0/docs/COMPAT-WORKFLOWS.md) and [Lima setup](https://github.com/ArtGurianov/lirci/blob/v0.6.0/docs/getting-started.md).

## Release assets

- [Wheel](https://github.com/ArtGurianov/lirci/releases/download/v0.6.0/lirci-0.6.0-py3-none-any.whl)
- [Source archive](https://github.com/ArtGurianov/lirci/releases/download/v0.6.0/lirci-0.6.0.tar.gz)
- [Release notes](https://github.com/ArtGurianov/lirci/releases/download/v0.6.0/RELEASE-NOTES.md)
- [SHA256SUMS](https://github.com/ArtGurianov/lirci/releases/download/v0.6.0/SHA256SUMS)
