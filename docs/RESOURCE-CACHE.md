# Resource cache

Declare immutable resources in `lirci.resources.yml` and warm them in the dedicated Lima Docker engine before starting jobs. `cache status` reads local metadata. `cache warm` pulls missing resources and checks that Docker can resolve them at the requested platform. A repeat on the same engine returns a hit without calling pull.

```yaml
schema: 1
profiles:
  default:
    images: [database]
    toolchains: [browser]
images:
  database:
    ref: docker.io/library/postgres@sha256:<platform-manifest-digest>
    platform: linux/arm64
toolchains:
  browser:
    preset: playwright
    ref: mcr.microsoft.com/playwright@sha256:<platform-manifest-digest>
    platform: linux/arm64
```

Replace the placeholders with verified digests. The Playwright preset uses Microsoft's official OCI image with the browser binaries and platform dependencies already installed. Select the image that matches the Playwright version in the project's package lock. The project still installs its application package dependencies separately.

```sh
lirci cache status --profile default
lirci cache warm --profile default
```

Use `--config PATH` to select another file. Supported platforms are `linux/arm64` and `linux/amd64`. Results are JSON with the pinned ref, platform, stable resource identity, whether a pull was requested, and local image identity and reported size when present. A pull can reuse Docker layers. A different digest can hit if it was previously warmed.

Jobs can use the same pinned reference with `docker run --pull=never` inside the guest. Keep the config committed and bind the actual resources used by each job in its execution policy. Warming the cache is separate from verifying job results. A profile selects a set of resources within the current engine. Use separate dedicated Lima homes for workloads with different trust, including Quick and Attest. Keep credentials and host Docker outside this VM.
