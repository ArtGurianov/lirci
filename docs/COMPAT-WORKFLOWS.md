# Reviewed project workflows

`lirci compat` plans and runs a bounded subset of a project's existing workflow. It uses the LIRCI scheduler and one common step worker. The project keeps its workflow, toolchain image, and release policy. The `compat` commands provide private diagnostics. A schema 2 policy can use the same worker for authorized execution.

## Project adapter

Place the adapter JSON below `scripts/ci-local/` in a separately reviewed launcher checkout. Invoke the CLI with the launcher's exact SHA. The candidate and optional integration checkout must carry the exact workflow bytes reviewed in that launcher.

```json
{
  "schema": 1,
  "workflow": ".github/workflows/test.yml",
  "tools": { "node": ["20", "22"], "python": ["3.12"] },
  "worker_image": "docker.io/example/worker@sha256:<digest>",
  "service_images": {
    "db:1": "docker.io/example/db@sha256:<digest>"
  },
  "resource_label": "ci.local-owner",
  "repository": "example/project",
  "guest_docker": false,
  "cache": "",
  "reuse": []
}
```

Preload the approved images in the dedicated VM. The controller accepts a pinned OCI reference or an exact local Docker image ID. The Dockerfile remains in the project so project-specific tools and OS packages can vary. The worker expects Bash, Git, Python with PyYAML, and the declared tool paths in the image. Service port mapping uses `socat` on worker loopback. `actions/setup-python` checks the version of `/opt/py/bin/python` before putting it on `PATH`.

`guest_docker` grants access to the private VM's Docker daemon for trusted image build and smoke suites. `resource_label` must match any project-side Docker shim so nested containers can be accounted for. The default puts each job on a separate guest Docker bridge. Explicitly set `tools.vm_loopback_jobs` only for existing jobs that require the guest VM loopback for Docker smoke tests. Such jobs share the guest network and require compatible port assignments. Use separate VMs for workloads of different trust.

## Commands

```sh
lirci compat plan --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher"
lirci compat run --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher" \
  --trusted-code --out "$first"
lirci compat resume --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher" \
  --trusted-code --receipt "$first" --out "$resumed"
lirci compat inspect --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher" \
  --receipt "$resumed"
```

The plan records the full source context, validated steps, expanded matrix values, job dependencies, and workflow and adapter digests. Attempt directories, ports, and resource names are runtime details. Use `--event` and `--base-ref` to represent the observed candidate. Hosted filters and concurrency settings remain at the provider. There is no implicit provider access and image pushes are refused.

Repeat `--job JOB` on `compat plan`, `run`, `inspect`, or `resume` to select workflow jobs for Review. Use the job IDs declared in YAML. Selecting a matrix job includes every expanded case. LIRCI validates the complete workflow and adds the selected jobs' transitive `needs`. An unknown job is refused before execution. Without `--job`, the plan includes all jobs.

Use the same effective job graph to inspect or resume a receipt. Reordering flags or explicitly selecting an already included prerequisite gives the same plan. A different graph is refused. Attestation continues to use its full policy-verified workflow.

Conditions depending on job outputs or results are evaluated after their prerequisites finish. Outputs from a matrix group must agree across successful cases before a consumer uses them. Receipts distinguish a conditional skip from a dependency block or a job failure. Failure handlers can read outputs written before a step failed. Dependent jobs explicitly configured to run after failure can read the job outputs of a failed single case.

Outputs and artifacts are tied to the job result in the host receipt. The host checks file names, byte counts and digests before materializing directly declared dependencies in the next job's `LIRCI_INPUT_ARTIFACTS` directory. Resume verifies the entire parent before execution. It reuses only explicitly allowed successful cases and reruns dependents of executed prerequisites. Every re-executed case gets a fresh checkout and fresh services. Downloads and immutable Docker layers can use the separate guest cache. Keep `reuse` empty until the inputs of each admitted job have been reviewed.

## Attest a reviewed workflow

Add `compat` to a [schema 2 policy](ATTESTED-RESUME.md). For example, use the following value to select a reviewed launcher and its adapter.

```json
{
  "launcher": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "adapter": "scripts/ci-local/lirci.json"
}
```

Generate `lirci compat plan` with the candidate head and base, the policy launcher, `--event pull_request`, and the candidate target branch as `--base-ref`. Use `identity_without_runtime.workflow_sha256` and `identity_without_runtime.plan_sha256` in the policy workflow, and pin the runner and backend as usual. This authorizes execution from the candidate head. Protected paths are checked against regular files in that Git commit.

List job IDs that must pass in `required_jobs`. A conditional skip is allowed for other jobs when the verified dependency results authorize it. A failure or blocked job always prevents eligibility. A job is eligible for reuse only when both the adapter and the policy allow it and its dependencies are reused from the same authorized parent.

Use the existing `lirci attest run`, `lirci attest resume`, `lirci attest evidence`, and `lirci attest verify` commands. Each run or resume obtains a new authorization. The private controller ledger seals job details and artifact bytes with the evidence. The policy byte limit covers these bytes as well as logs and receipt metadata. A diagnostic `compat` receipt cannot be used as an attested parent.

The adapter's `reuse` list is empty by default. Add each job approved for reuse explicitly. If a job exceeds the 4 MiB log limit, LIRCI marks it as an infrastructure failure and stops the run.

## Optional project manifest

Put `lirci.yml` in the reviewed launcher to provide diagnostic launch profiles. The adapter still selects the workflow and defines the runtime and reuse rules.

```yaml
schema: 1
adapter: scripts/ci-local/lirci.json
resources:
  file: lirci.resources.yml
  profile: default
profiles:
  default:
    parallel: 2
  sequential:
    parallel: 1
  fast:
    parallel: 4
```

`schema` and `adapter` are required. `resources` and `profiles` are optional. A profile controls the number of scheduling slots (1, 2, or 4). When `--profile` is omitted, LIRCI uses the manifest's `default` profile if present, or two slots otherwise. An explicit `--parallel` on `run` or `resume` takes precedence. All profiles use the full graph selected by the workflow and event.

```sh
lirci config validate --manifest lirci.yml
lirci config show --resolved --repo . --launcher "$reviewed_launcher" \
  --manifest lirci.yml --profile fast --parallel 2
lirci compat plan --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher" \
  --manifest lirci.yml --profile fast
lirci compat run --repo . --head "$head" --base "$base" --launcher "$reviewed_launcher" \
  --manifest lirci.yml --profile fast --trusted-code --out "$first"
```

`validate` checks the local YAML so it can be used before committing. `show --resolved` and all four `compat` commands read the repository-relative manifest path from the exact launcher commit. They preserve the explicit source arguments and trust confirmation. Use either `--manifest` or `--adapter`. Commands without `--manifest` keep their existing behavior.

The optional `resources` reference is shown alongside the resolved execution settings. Pass its file and profile explicitly to `lirci cache warm --config lirci.resources.yml --profile default` when you want to preload those resources. Validation checks the reference syntax. The cache command validates the resource file and its selected profile. `config validate`, `config show` and `compat plan` run offline without starting the VM or warming the cache.

`compat resume` and `compat inspect` accept the same manifest selection. A receipt generated using explicit flags can be resumed or inspected with an equivalent manifest and vice versa. The receipt format and identity checks stay the same, including the runner, launcher, effective adapter, checkout and runtime checks. The manifest checksum in `config show --resolved` identifies the reviewed YAML for reference. It is not a new receipt field. The manifest is unavailable to `attest`, which continues to use its trusted policy.

Existing CLI invocations remain supported. Resume requires the same runner digest as the parent receipt. After upgrading to v0.5.0 from v0.4.0 or a release candidate, start a fresh run. The new build reports `RECEIPT_IDENTITY_MISMATCH` when asked to resume from an earlier build's receipt.
