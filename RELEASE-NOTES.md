# LIRCI v0.4.0 release candidate

- `lirci cache warm` and `lirci cache status` preload and inspect digest-pinned OCI images and Playwright resources in the dedicated VM.
- Jobs can start disposable test services in their own Docker networks. Re-executed jobs start with fresh services and data directories.
- The Apple Silicon Rosetta profile uses a read-only translation runtime mount and records its digest in the backend identity.
- `lirci compat` compiles reviewed workflow files into a DAG and supports conditional jobs, selected setup actions, outputs and receipt-backed artifact handoff. The project keeps its own adapter and runtime image.
- A schema 2 policy can authorize a reviewed compatibility plan. The controller seals outputs and artifacts with their job provenance. Resume requires a new authorization and checks the sealed parent, artifact bytes, runtime generation and dependency results before starting work.
- Local execution and offline verification work without a hosting account. GitHub, GitLab.com and Bitbucket Cloud integrations remain Advisory. Required merge-gate enforcement remains experimental.

See the [Homebrew quickstart](README.md#install-with-homebrew) and the [reviewed workflow guide](docs/COMPAT-WORKFLOWS.md).
