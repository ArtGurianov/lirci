# Synthetic demo

No real project inputs. It does shell checks, a PostgreSQL arithmetic query in a disposable container, two declared AMD64 builds/runs, and a final smoke check. No listening ports. PostgreSQL uses synthetic trust-mode auth on a container with `--network none`; don't copy that setting into real deployments. Workload containers and job sources aren't part of the receipt.

The committed image lock pins the official PostgreSQL and Alpine indexes. To refresh the lock, resolve the candidate indexes in the dedicated VM:

```sh
export LIMA_HOME="$HOME/.local-ci-runner-lima"
for image in postgres:16 alpine:3.21; do
  limactl shell --workdir=/tmp local-ci-v01 -- \
    sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
    docker --host unix:///run/docker.sock buildx imagetools inspect "docker.io/library/$image"
done
```

Record only these two references, in this order, in `demo/images.lock`:

```text
docker.io/library/postgres@sha256:<manifest digest with linux/arm64>
docker.io/library/alpine@sha256:<manifest digest with linux/amd64>
```

Use the top-level `Digest:` field and check the listed platforms, not an arbitrary attestation/other architecture digest. Commit the refreshed lock before running the demo. Use the same commit and lock for both attempts in a resume test.
