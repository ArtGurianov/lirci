"""Job-scoped containers and test services on the guest's Docker engine."""
import shlex

from .isolation import resource_namespace

CONTAINER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DOCKER = f"sudo -n env -i PATH={CONTAINER_PATH} docker --host unix:///run/docker.sock"
LABEL = "io.lirci.resource"


def ready_commands(service, namespace):
    target = namespace + "-" + service.name
    ready = shlex.join(("container", "exec", target, *service.ready))
    return (
        f'deadline=$((SECONDS + {service.ready_seconds}))\n'
        f'while ! timeout -k 1s 2s {DOCKER} {ready} </dev/null >/dev/null 2>&1; do\n'
        f'  (( SECONDS < deadline )) || fail {shlex.quote("readiness " + service.name)}\n'
        '  sleep 0.25\n'
        'done\n'
        f'echo {shlex.quote("[local-ci] service ready: " + service.name)}'
    )


def job_container(job, attempt, script, nonce):
    namespace = resource_namespace(attempt, job.id)
    owner = f"{LABEL}={namespace}"
    setup = [
        "set -eu",
        "fail() { printf '[local-ci] service infrastructure: %s\\n' \"$1\" >&2; exit 125; }",
        f"{DOCKER} network create --driver bridge --internal --label {owner} {namespace} "
        " </dev/null >/dev/null || fail network",
    ]
    for service in job.services:
        env = [part for key, value in service.env.items() for part in ("--env", f"{key}={value}")]
        args = ("container", "run", "--detach", "--pull=never", "--platform", service.image.platform,
                "--label", owner, "--name", namespace + "-" + service.name, "--network", namespace,
                "--network-alias", service.name, *env, service.image.ref, *service.command)
        setup.append(f"{DOCKER} {shlex.join(args)} </dev/null >/dev/null || fail {shlex.quote('start ' + service.name)}")
    setup.extend(ready_commands(service, namespace) for service in job.services)

    inner = (
        "set -eu\n"
        "umask 077\n"
        "jobdir=$(mktemp -d /tmp/localci.XXXXXXXX) || exit 125\n"
        "mkdir \"$jobdir/source\" \"$jobdir/home\" || exit 125\n"
        "tar -xf - -C \"$jobdir/source\" --no-same-owner --no-same-permissions || exit 125\n"
        "cd \"$jobdir/source\" || exit 125\n"
        f"exec env -i PATH={CONTAINER_PATH} HOME=\"$jobdir/home\" TMPDIR=\"$jobdir\" LC_ALL=C "
        f"LOCAL_CI_RESOURCE={namespace} /bin/bash --noprofile --norc -c {shlex.quote(script)} </dev/null\n"
    )
    args = ("container", "run", "--interactive", "--pull=never", "--platform", job.container.platform,
            "--label", owner, "--name", namespace + "-job", "--network", namespace,
            "--entrypoint", "/bin/bash", job.container.ref, "--noprofile", "--norc", "-c", inner)
    setup.append(f"exec {DOCKER} {shlex.join(args)}")
    shell = shlex.quote("\n".join(setup))
    return (
        "set -eu\n"
        f"docker() {{ timeout -k 1s 3s {DOCKER} \"$@\" </dev/null; }}\n"
        "cleanup() {\n"
        "  local containers networks ids\n"
        f"  containers=$(docker container ls -aq --filter label={owner}) || return 1\n"
        "  if [ -n \"$containers\" ]; then\n"
        "    mapfile -t ids <<< \"$containers\"\n"
        "    docker container rm -fv \"${ids[@]}\" >/dev/null || return 1\n"
        "  fi\n"
        f"  networks=$(docker network ls -q --filter label={owner}) || return 1\n"
        "  if [ -n \"$networks\" ]; then\n"
        "    mapfile -t ids <<< \"$networks\"\n"
        "    docker network rm \"${ids[@]}\" >/dev/null || return 1\n"
        "  fi\n"
        f"  containers=$(docker container ls -aq --filter label={owner}) || return 1\n"
        f"  networks=$(docker network ls -q --filter label={owner}) || return 1\n"
        "  [ -z \"$containers\" ] && [ -z \"$networks\" ]\n"
        "}\n"
        "trap 'cleanup || true' EXIT\n"
        "trap 'exit 125' HUP INT TERM\n"
        "rc=0\n"
        f"timeout -k 5s {job.seconds}s /bin/bash --noprofile --norc -c {shell} || rc=$?\n"
        "if ! cleanup; then\n"
        "  echo '[local-ci] service infrastructure: cleanup unconfirmed' >&2\n"
        "  rc=125\n"
        "fi\n"
        "trap - EXIT\n"
        "case \"$rc\" in 126|127) rc=125;; esac\n"
        f"printf '\\nLOCALCI_END_{nonce}:%s\\n' \"$rc\"\n"
    )
