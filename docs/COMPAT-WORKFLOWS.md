# Reviewed project workflows

`lirci compat` plans and runs a bounded subset of a project's existing workflow. It uses the LIRCI scheduler and one common step worker. The project keeps its workflow, toolchain image, and release policy. This is a private diagnostic execution path.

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

Preload the approved images in the dedicated VM. The controller accepts a pinned OCI reference or an exact local Docker image ID. The Dockerfile remains in the project so project-specific tools and OS packages can vary. The worker expects Bash, Git, Python with PyYAML, and the declared tool paths in the image. Service port mapping uses `socat` on worker loopback.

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

Conditions depending on job outputs or results are evaluated after their prerequisites finish. Outputs from a matrix group must agree across successful cases before a consumer uses them. Receipts distinguish a conditional skip from a dependency block or a job failure.

Outputs and artifacts are tied to the job result in the host receipt. The host checks file names, byte counts and digests before materializing directly declared dependencies in the next job's `LIRCI_INPUT_ARTIFACTS` directory. Resume verifies the entire parent before execution. It reuses only explicitly allowed successful cases and reruns dependents of executed prerequisites. Every re-executed case gets a fresh checkout and fresh services. Downloads and immutable Docker layers can use the separate guest cache. Keep `reuse` empty until the inputs of each admitted job have been reviewed.

The compatibility receipt is diagnostic. The standard `attest` CLI and existing project release consumers have separate authorization and evidence formats.
