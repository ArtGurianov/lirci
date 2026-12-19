# LIRCI v0.4.0

- `lirci cache warm` and `lirci cache status` preload and inspect digest-pinned OCI images and Playwright resources in the dedicated VM.
- Jobs can start disposable test services in their own Docker networks. Re-executed jobs start with fresh services and data directories.
- The Apple Silicon Rosetta profile uses a read-only translation runtime mount and records its digest in the backend identity.
- `lirci compat` compiles reviewed workflow files into a DAG and supports conditional jobs, selected setup actions, outputs and receipt-backed artifact handoff. The project keeps its own adapter and runtime image.
- A schema 2 policy can authorize a reviewed compatibility plan. The controller seals outputs and artifacts with their job provenance. Resume requires a new authorization and checks the sealed parent, artifact bytes, runtime generation and dependency results before starting work.
- Local execution and offline verification work without a hosting account. GitHub, GitLab.com and Bitbucket Cloud integrations remain Advisory. Required merge-gate enforcement remains experimental.

## Limits

- LIRCI retains up to 4 MiB of log output per job. A job that exceeds this limit is reported as an infrastructure failure and the run stops.
- The `compat` adapter's reuse allowlist is empty by default. Explicitly allow jobs in `reuse` before using `compat resume`. Attested resume also requires policy approval for each reused job's inputs and a fresh authorization.

## Install and get started

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

Run the five-job [Homebrew quickstart](https://github.com/ArtGurianov/lirci/blob/v0.4.0/README.md#run-the-synthetic-demo). See the [reviewed workflow guide](https://github.com/ArtGurianov/lirci/blob/v0.4.0/docs/COMPAT-WORKFLOWS.md), [attested resume requirements](https://github.com/ArtGurianov/lirci/blob/v0.4.0/docs/ATTESTED-RESUME.md), and [resource cache guide](https://github.com/ArtGurianov/lirci/blob/v0.4.0/docs/RESOURCE-CACHE.md).
