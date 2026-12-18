#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
  final)
    if [[ -e /var/lib/local-ci-demo/fail-on-purpose ]]; then
      printf '%s\n' 'Synthetic smoke failure requested by operator.'
      exit 42
    fi
    printf '%s\n' smoke-ok
    exit 0
    ;;
  postgres|amd64) ;;
  *) exit 2 ;;
esac
docker_vm() {
  sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin     docker --host unix:///run/docker.sock "$@"
}
test -n "${LOCAL_CI_RESOURCE:-}"
readarray -t images < demo/images.lock
[[ ${#images[@]} = 2 ]]
[[ ${images[0]} =~ ^(docker.io/library/)?postgres@sha256:[0-9a-f]{64}$ ]]
[[ ${images[1]} =~ ^(docker.io/library/)?alpine@sha256:[0-9a-f]{64}$ ]]
case "$1" in
  postgres)
    container="$LOCAL_CI_RESOURCE-pg"
    trap 'docker_vm rm --force "$container" >/dev/null 2>&1 || true' EXIT
    docker_vm run --network none --name "$container" --detach       --env POSTGRES_HOST_AUTH_METHOD=trust "${images[0]}"
    ok=false
    for _ in {1..45}; do
      if docker_vm exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
        ok=true
        break
      fi
      sleep 1
    done
    "$ok"
    test "$(docker_vm exec "$container" psql -h 127.0.0.1 -U postgres -Atc 'SELECT 6 * 7')" = 42
    printf '%s\n' postgres-smoke-ok
    ;;
  amd64)
    tag="$LOCAL_CI_RESOURCE:demo"
    trap 'docker_vm image rm "$tag" >/dev/null 2>&1 || true' EXIT
    docker_vm buildx build --platform linux/amd64 --load -t "$tag"       --build-arg "BASE_IMAGE=${images[1]}" --build-arg "DEMO_BUILD_MODE=$DEMO_BUILD_MODE" demo
    test "$(docker_vm image inspect "$tag" --format '{{.Os}}/{{.Architecture}}')" = linux/amd64
    docker_vm run --rm --network none --platform linux/amd64 "$tag"
    ;;
esac
