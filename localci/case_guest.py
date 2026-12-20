"""Lima-side setup for one compatibility job. Runs with the guest Docker socket."""
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time

from .services import LABEL

ENGINE = ["docker", "--host", "unix:///run/docker.sock"]


def docker(*args, timeout=30):
    return subprocess.check_output([*ENGINE, *args], text=True, timeout=timeout).strip()


def clean(namespace, label):
    for kind, stop, extra in (("container", "rm", ("-fv",)), ("network", "rm", ()), ("volume", "rm", ())):
        identifiers = set()
        for key in {LABEL, label}:
            options = ["ls", "-q", "--filter", f"label={key}={namespace}"]
            if kind == "container":
                options.append("-a")
            identifiers.update(docker(kind, *options).splitlines())
        if identifiers:
            docker(kind, stop, *extra, *sorted(identifiers))


def ready(names, seconds=100):
    deadline = time.monotonic() + seconds
    template = "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
    while names:
        for name in tuple(names):
            state = docker("container", "inspect", "-f", template, name, timeout=5)
            if state in {"running healthy", "running none"}:
                names.remove(name)
            elif not state.startswith(("running ", "created ")):
                raise RuntimeError("service stopped before readiness")
        if not names:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("service readiness timeout")
        time.sleep(0.5)


def session(root, directory, namespace):
    if not re.fullmatch(r"localci-[a-f0-9]{24}", namespace):
        raise RuntimeError("invalid guest namespace")
    case = json.loads((directory / "spec.json").read_bytes())
    node = case["node"]
    resolved = case["runtime"]
    legacy_label = resolved["resource_label"]
    worker = resolved["worker_image"]
    home = directory / "h"
    scratch = directory / "t"
    checkout = directory / "s"
    for folder in (home, scratch):
        folder.mkdir(mode=0o700)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_LFS_SKIP_SMUDGE": "1"}
    # Git checkout modes need to remain usable by unprivileged services in the VM.
    old = os.umask(0o022)
    try:
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "clone", "-q", "--no-checkout",
                        str(root / "source.git"), str(checkout)], check=True, env=env, timeout=120)
        subprocess.run(["git", "-C", str(checkout), "-c", "core.hooksPath=/dev/null", "checkout", "-q", "--detach",
                        case["source"]["checkout"]], check=True, env=env, timeout=120)
        subprocess.run(["git", "-C", str(checkout), "remote", "remove", "origin"], check=True, env=env, timeout=10)
    finally:
        os.umask(old)
    labels = ["--label", f"{LABEL}={namespace}", "--label", f"{legacy_label}={namespace}"]
    network = "host" if node["network"] == "vm-loopback" else namespace
    if network != "host":
        docker("network", "create", "--driver", "bridge", *labels, namespace)
    names = []
    proxies = []
    for alias, service in node["services"].items():
        name = f"{namespace}-{alias}"
        args = ["container", "run", "--detach", "--pull=never", *labels,
                "--name", name, "--network", network, "--network-alias", alias]
        for key, value in service.get("env", {}).items():
            args.extend(("--env", f"{key}={value}"))
        args.extend(shlex.split(service.get("options", "")))
        args.append(resolved["service_images"][service["image"]])
        docker(*args)
        names.append(name)
        for mapping in service.get("ports", []):
            host, container = str(mapping).split(":")
            proxies.append((host, alias, container))
    ready(names)
    entry = ["set -eu"]
    for host, alias, container in proxies:
        entry.append(shlex.join(["socat", f"TCP-LISTEN:{host},bind=127.0.0.1,fork,reuseaddr",
                                 f"TCP:{alias}:{container}"]) + " &")
    for host, _, _ in proxies:
        entry.append(f"for i in {{1..20}}; do (true </dev/tcp/127.0.0.1/{host}) 2>/dev/null && break; sleep .2; done")
        entry.append(f"(true </dev/tcp/127.0.0.1/{host}) 2>/dev/null")
    command = "/usr/bin/python3 -B -m localci.worker " + shlex.join(
        (str(directory / "spec.json"), str(checkout), str(directory / "out"), str(scratch / "runner")))
    entry.append("exec " + command)
    environment = {
        "PYTHONPATH": "/lirci", "HOME": str(home), "TMPDIR": str(scratch), "TERM": "dumb",
        "GITHUB_RUN_ID": "local-" + case["attempt"], "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY": resolved["repository"],
        "CI_CONTAINER": namespace + "-job", "CI_RUN_LABEL": namespace, "CI_NETWORK": network,
        "COREPACK_HOME": "/cache/corepack", "PIP_CACHE_DIR": "/cache/pip",
        "npm_config_store_dir": "/cache/pnpm-store", "npm_config_cache": "/cache/npm", "npm_config_prefer_offline": "true",
        "LIRCI_INPUT_ARTIFACTS": str(directory / "inputs"),
    }
    args = ["container", "run", "--pull=never", *labels, "--name", namespace + "-job", "--network", network,
            "-v", f"{directory}:{directory}", "-v", f"{root / 'runner'}:/lirci:ro"]
    if resolved["cache"]:
        args.extend(("-v", f"{resolved['cache']}:/cache"))
    if resolved["guest_docker"]:
        args.extend(("-v", "/run/docker.sock:/var/run/docker.sock"))
    for name, value in environment.items():
        args.extend(("-e", f"{name}={value}"))
    args.extend(("-w", str(checkout), "--entrypoint", "/bin/bash", worker, "--noprofile", "--norc", "-c",
                 'export PATH="/opt/ci-shims:$PATH"\n' + "\n".join(entry)))
    try:
        code = subprocess.run([*ENGINE, *args], stdin=subprocess.DEVNULL,
                              timeout=node["timeout"] * 60 + 10).returncode
    finally:
        clean(namespace, legacy_label)
    if code in {0, 1} and (directory / "out/result.json").is_file():
        return code
    raise RuntimeError("case returned without worker evidence")


def main():
    def _on_signal(_signum, _frame):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGHUP, _on_signal)
    root, directory, namespace = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    try:
        return session(root, directory, namespace)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, SystemExit) as error:
        # Everything provisioned by this job has an owner label. Confirm cleanup on errors/signals as well.
        if not isinstance(error, SystemExit):
            print(str(error), file=sys.stderr)
        try:
            label = json.loads((directory / "spec.json").read_bytes())["runtime"]["resource_label"]
            clean(namespace, label)
        except (OSError, ValueError, subprocess.SubprocessError):
            print("COMPAT_CLEANUP_UNCONFIRMED", file=sys.stderr)
        return 143 if isinstance(error, SystemExit) else 125


if __name__ == "__main__":
    sys.exit(main())
