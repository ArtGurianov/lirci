# Test services

A job can run in a pinned OCI image and start services for its own matrix case. Use the same contract for a database, a queue or another disposable dependency. The job starts in a fresh source directory. Use `$TMPDIR` for files such as a SQLite database.

```yaml
jobs:
  integration:
    runs-on: ubuntu-latest
    container:
      image: "docker.io/acme/test-tools@sha256:<runner-manifest-digest>"
      platform: linux/arm64
    services:
      db:
        image: "docker.io/library/postgres@sha256:<postgres-manifest-digest>"
        env:
          POSTGRES_PASSWORD: "synthetic-ci-password"
        ready:
          command: ["pg_isready", "-h", "127.0.0.1", "-U", "postgres"]
          timeout-seconds: 30
    steps:
      - run: bash scripts/test-integration.sh db
```

Replace the placeholder digests and warm the images with [`cache warm`](RESOURCE-CACHE.md). Declare the same references and platforms in `lirci.resources.yml`. Container jobs use local images with pull disabled. A job image needs Bash, `env`, `mktemp` and a compatible `tar`; include the tools your tests use.

- A job container accepts a digest-pinned `image` and optional `platform`. The default platform is `linux/arm64`. Each job can declare up to four services by DNS alias. Use the alias from the job or another service on the same network.
- A service additionally accepts `env`, an optional `command` argument list and a required `ready.command` argument list. `command` replaces the image command. Readiness runs inside the service, with a 30-second default budget and a 1–120 second range. Any database schema, indexes or seed data belong in the repository's test setup steps. Use synthetic values in workflow configuration.
- Each executed case gets its own internal Docker network and fresh service containers. The guest engine does not publish ports or attach a Docker socket, host mounts or persistent storage to these containers. LIRCI removes the containers, including anonymous volumes, and the network before recording the job result. This is isolation between cooperating test workloads in a trusted VM. A separate VM is still required for a separate trust domain.
- The exact plan binds image references, platforms and service options to the receipt. `resume` reuses compatible successful results without starting containers. A retried case starts with new containers or an empty SQLite workspace and runs setup again. Both job and service images can be warm. Mutable database state is never restored from a checkout or an earlier receipt.

For MongoDB, use the same service declaration with a pinned MongoDB image, its own readiness command and the topology your tests require. This contract does not create database clusters or configure replication automatically.
