"""macOS Apple Silicon → dedicated plain Lima VM → VM-local rootful Docker."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import time
import uuid

import yaml

from .isolation import host_shares, resource_namespace
from .model import Refused, canonical, digest
from .receipt import LOG_LIMIT, load_unique, private_dir, read_at, write_atomic
from .services import job_container
from .workflow import Loader

LIMA_HOME = ".local-ci-runner-lima"
INSTANCE = "local-ci-v01"
PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
MAX_SCRIPT = 48_000
IMAGE_ROOT = "https://cloud-images.ubuntu.com/"
PROFILE_FIELDS = {"arch", "vmType", "plain", "mounts", "containerd", "ssh",
                  "images", "cpus", "memory", "disk", "provision"}
ROSETTA_PROFILE = {"enabled": True, "binfmt": False}


def bounded(argv, env, seconds, limit, stdin=None):
    """Read only fixed framing + bounded stream; never unpack guest archives on the host."""
    begin = time.monotonic()
    data = bytearray()
    with subprocess.Popen(argv, env=env, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remain = begin + seconds - time.monotonic()
                    if remain <= 0 or not selector.select(remain):
                        raise Refused("BACKEND_WATCHDOG")
                    block = os.read(proc.stdout.fileno(), min(64 * 1024, limit + 1 - len(data)))
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > limit:
                        raise Refused("BACKEND_LOG_LIMIT")
            remain = begin + seconds - time.monotonic()
            return proc.wait(timeout=max(0.01, remain)), bytes(data)
        except subprocess.TimeoutExpired as error:
            raise Refused("BACKEND_WATCHDOG") from error
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired as error:
                    raise Refused("BACKEND_LOCAL_STOP_UNCONFIRMED") from error


def profile(data):
    try:
        # Keep the effective local instance config no more permissive than the private template.
        if len(data) > 32768 or any(isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken,
                yaml.tokens.TagToken)) for t in yaml.scan(data)):
            raise Refused("LIMA_CONFIG_REFUSED")
        doc = yaml.load(data, Loader=Loader)
    except (yaml.YAMLError, RecursionError) as error:
        raise Refused("LIMA_CONFIG_REFUSED") from error
    if (type(doc) is not dict or doc.keys() - {"rosetta", "networkOpts"} != PROFILE_FIELDS or doc["arch"] != "aarch64"
            or doc["vmType"] != "vz" or doc["plain"] is not True or doc["mounts"] != []
            or doc["ssh"] != {"forwardAgent": False, "loadDotSSHPubKeys": False}
            or doc["containerd"] != {"system": False, "user": False}):
        raise Refused("LIMA_CONFIG_REFUSED: use the dedicated plain no-mount template")
    # Python equality allows 0 == False; check schema explicitly.
    if any(v is not False for key in ("ssh", "containerd") for v in doc[key].values()):
        raise Refused("LIMA_CONFIG_REFUSED")
    if "networkOpts" in doc:
        network = doc["networkOpts"]
        if type(network) is not dict or network.keys() != {"hostLoopback"} or network["hostLoopback"] is not False:
            raise Refused("LIMA_CONFIG_REFUSED: networkOpts must disable host loopback")
    if "rosetta" in doc:
        rosetta = doc["rosetta"]
        if (type(rosetta) is not dict or rosetta.keys() != ROSETTA_PROFILE.keys()
                or any(rosetta[key] is not value for key, value in ROSETTA_PROFILE.items())):
            raise Refused("LIMA_CONFIG_REFUSED: use the dedicated read-only Rosetta template")
    rows = doc["images"]
    if (type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict
            or rows[0].keys() != {"location", "arch", "digest"}):
        raise Refused("LIMA_PIN_REQUIRED")
    image = rows[0]
    if (type(image["location"]) is not str or not image["location"].startswith(IMAGE_ROOT)
            or image["arch"] != "aarch64" or type(image["digest"]) is not str
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image["digest"])):
        raise Refused("LIMA_PIN_REQUIRED")
    return doc


def workload(job, attempt):
    command = []
    for step in job.steps:
        if step.run is None:
            continue  # verified checkout was the exact pinned archive, before the first step
        args = shlex.join([*("=".join(kv) for kv in {**job.env, **step.env}.items()),
                           "/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step.run])
        command.append("printf '%s\\n' " + shlex.quote("[local-ci] " + step.name))
        command.append("env " + args)
    script = "set -euo pipefail\n" + "\n".join(command) + "\n"
    nonce = uuid.uuid4().hex
    outer = job_container(job, attempt, script, nonce) if job.container is not None else (
        "set -eu\n"
        "umask 077\n"
        "jobdir=$(mktemp -d /tmp/localci.XXXXXXXX)\n"
        "trap 'rm -rf -- \"$jobdir\"' EXIT\n"
        "mkdir \"$jobdir/source\" \"$jobdir/home\"\n"
        "tar -xf - -C \"$jobdir/source\" --no-same-owner --no-same-permissions\n"
        "cd \"$jobdir/source\"\n"
        "set +e\n"
        f"env -i PATH={PATH} HOME=\"$jobdir/home\" TMPDIR=\"$jobdir\" LC_ALL=C "
        f"LOCAL_CI_RESOURCE={resource_namespace(attempt, job.id)} "
        f"timeout -k 10s {job.seconds}s /bin/bash --noprofile --norc -c {shlex.quote(script)} </dev/null\n"
        "rc=$?\n"
        "set -e\n"
        "cd /\n"
        "rm -rf -- \"$jobdir\"\n"
        "trap - EXIT\n"
        f"printf '\\nLOCALCI_END_{nonce}:%s\\n' \"$rc\"\n"
        "exit 0\n"
    )
    if len(outer.encode("utf-8")) > MAX_SCRIPT:
        raise Refused("WORKLOAD_COMMAND_LIMIT")
    return outer, nonce


PROBE = """set -eu
for tool in bash git tar timeout docker curl; do command -v "$tool" >/dev/null; done
test "$(uname -m)" = aarch64
test -z "${SSH_AUTH_SOCK-}"
printf '%s\\n' LOCALCI_PROBE_V1
cat /etc/machine-id
test "$(sudo -n stat -c '%u' /run/docker.sock)" = 0
test -S /run/docker.sock
sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin docker --host unix:///run/docker.sock info --format '{{json .}}'
sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin docker --host unix:///run/docker.sock buildx version
printf '%s\\n' LOCALCI_MOUNTS
cat /proc/1/mounts
"""


QEMU_PROBE = "command -v qemu-x86_64-static >/dev/null || exit 1\n" + PROBE
ROSETTA_PROBE = """set -eu
registration=/proc/sys/fs/binfmt_misc/rosetta
if [ ! -e "$registration" ] || [ "$(head -n 1 "$registration")" != enabled ]; then
  printf '%s\\n' LOCALCI_ROSETTA_BINFMT_DISABLED
  exit 41
fi
grep -Fxq 'interpreter /mnt/lima-rosetta/rosetta' "$registration"
grep -Fxq 'flags: OCF' "$registration"
test ! -e /proc/sys/fs/binfmt_misc/qemu-x86_64
test -x /mnt/lima-rosetta/rosetta
sha256sum /mnt/lima-rosetta/rosetta
""" + PROBE


def check_probe(raw, *, rosetta=False):
    try:
        translator = None
        if rosetta:
            line, raw = raw.split(b"\n", 1)
            match = re.fullmatch(rb"([a-f0-9]{64})  /mnt/lima-rosetta/rosetta", line)
            if match is None:
                raise Refused("LIMA_RUNTIME_REFUSED: Rosetta translator digest missing")
            translator = match[1].decode("ascii")
        marker, machine, details, buildx, mount_marker, mounts = raw.decode("utf-8").split("\n", 5)
        info = json.loads(details)
        if (marker != "LOCALCI_PROBE_V1" or mount_marker != "LOCALCI_MOUNTS" or
                not re.fullmatch(r"[a-f0-9]{32}", machine) or type(info) is not dict
                or info.get("OSType") != "linux" or info.get("OperatingSystem") == "Docker Desktop"
                or info.get("Architecture") not in {"aarch64", "arm64"} or not mounts
                or not buildx.startswith("github.com/docker/buildx")
                or not info.get("ID") or not info.get("ServerVersion")
                or any("rootless" in str(x) for x in info.get("SecurityOptions", []))
                or host_shares(mounts, rosetta=rosetta)
                or not any(len(line.split()) >= 4 and line.split()[1] == "/" for line in mounts.splitlines())):
            raise Refused("LIMA_RUNTIME_REFUSED: Linux aarch64, rootful Docker and configured mount policy required")
        runtime = {"guest": machine, "daemon": info["ID"], "docker": info["ServerVersion"],
                   "uname": info.get("KernelVersion"), "buildx": buildx}
        if translator is not None:
            runtime["rosetta_sha256"] = translator
        return runtime
    except (UnicodeError, ValueError, TypeError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused("LIMA_PROBE_FORMAT") from error


class Lima:
    def __init__(self, *, home=None):
        if platform.system() != "Darwin" or platform.machine() != "arm64":
            raise Refused("BACKEND_UNAVAILABLE: use native Apple Silicon macOS")
        if home is not None and not home.is_absolute():
            raise Refused("LIMA_HOME_PATH: supply an absolute dedicated Lima directory")
        self.command = shutil.which("limactl")
        if not self.command:
            raise Refused("BACKEND_UNAVAILABLE: limactl not found")
        self.home = Path.home() / LIMA_HOME if home is None else home
        self.dirty = self.home / "interrupted"
        self.env = {"HOME": str(Path.home()), "LIMA_HOME": str(self.home),
                    "PATH": os.environ.get("PATH", PATH), "LC_ALL": "C"}
        self.fingerprint = None
        self._generation_record = None
        self._generation_before = None

    def execute(self, script, seconds, limit, stdin=None):
        return bounded([self.command, "shell", "--workdir=/tmp", INSTANCE, "--",
                        "/bin/bash", "--noprofile", "--norc", "-c", script],
                       self.env, seconds, limit, stdin)

    def verify(self, *, leased=False):
        with private_dir(self.home):
            if not leased and os.path.lexists(self.dirty):
                raise Refused("LIMA_PREVIOUS_RUN_UNCLEAN: follow the documented recovery procedure")
            config = self.home / "_config"
            for name in ("default.yaml", "override.yaml"):
                if os.path.lexists(config / name):
                    raise Refused("LIMA_GLOBAL_OVERRIDE_REFUSED")
            instance = self.home / INSTANCE
            meta = instance.lstat()
            if instance.is_symlink() or meta.st_uid != os.getuid():
                raise Refused("LIMA_INSTANCE_REFUSED")
            fd = os.open(instance, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                # Lima may write this non-secret configuration mode 0644 inside private LIMA_HOME.
                in_fd = os.open("lima.yaml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(in_fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                        raise Refused("LIMA_CONFIG_REFUSED")
                    config_data = stream.read(32769)
            finally:
                os.close(fd)
            settings = profile(config_data)
        code, version = bounded([self.command, "--version"], self.env, 10, 4096)
        if code:
            raise Refused("LIMA_VERSION_UNAVAILABLE")
        version_match = re.search(rb"\b(\d+)\.(\d+)\.(\d+)\b", version)
        if not version_match or int(version_match[1]) != 2:
            raise Refused("LIMA_VERSION_UNSUPPORTED: use Lima 2.x")
        host_loopback_disabled = "networkOpts" in settings
        if host_loopback_disabled and int(version_match[2]) < 3:
            raise Refused("LIMA_VERSION_UNSUPPORTED: disabling host loopback requires Lima 2.3 or later")
        rosetta = "rosetta" in settings
        code, output = self.execute(ROSETTA_PROBE if rosetta else QEMU_PROBE, 30, 128 * 1024)
        if code:
            if rosetta and b"LOCALCI_ROSETTA_BINFMT_DISABLED" in output:
                raise Refused(
                    "LIMA_ROSETTA_BINFMT_DISABLED: register /mnt/lima-rosetta/rosetta in /etc/binfmt.d and restart systemd-binfmt"
                )
            raise Refused("LIMA_PROBE_FAILED: check the VM and provisioning; see acceptance docs")
        runtime = check_probe(output, rosetta=rosetta)
        value = {"runtime": runtime, "lima": version.decode("ascii").strip(),
                 "config_sha256": digest(config_data), "instance": INSTANCE,
                 "amd64_binfmt": "rosetta" if rosetta else "qemu"}
        if host_loopback_disabled:
            value["host_loopback"] = False
        self.fingerprint = digest(canonical(value))
        return value

    def _generation_identity(self):
        disk = (self.home / INSTANCE / "disk").lstat()
        if not stat.S_ISREG(disk.st_mode) or disk.st_uid != os.getuid() or disk.st_mode & 0o022:
            raise Refused("LIMA_GENERATION_DISK_REFUSED")
        code, boot = self.execute("cat /proc/sys/kernel/random/boot_id", 10, 128)
        if code or not re.fullmatch(rb"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n", boot):
            raise Refused("LIMA_GENERATION_BOOT_UNCONFIRMED")
        return [disk.st_dev, disk.st_ino, round(disk.st_birthtime * 1_000_000)], boot.decode("ascii").strip()

    def _write_generation(self, record, *, closed):
        write_atomic(self.home, "resume-generation.json", canonical({**record, "closed": closed}))

    def generation(self):
        disk, boot = self._generation_identity()
        record = self._generation_before
        if record and record["disk"] == disk and record["closed"]:
            raise Refused("LIMA_GENERATION_CLOSED: recreate and requalify the dedicated VM")
        if not record or (record["disk"], record["boot"], record["runtime"]) != (disk, boot, self.fingerprint):
            record = {"disk": disk, "boot": boot, "runtime": self.fingerprint, "id": uuid.uuid4().hex}
        self._write_generation(record, closed=True)
        self._generation_record = record
        return record["id"]

    def confirm_generation(self):
        record = self._generation_record
        self.verify(leased=True)
        disk, boot = self._generation_identity()
        if (disk, boot, self.fingerprint) != (record["disk"], record["boot"], record["runtime"]):
            raise Refused("LIMA_GENERATION_CHANGED_DURING_RUN")

    @contextmanager
    def lease(self):
        with private_dir(self.home) as directory:
            fd = os.open("runner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         mode=0o600, dir_fd=directory)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise Refused("LIMA_BUSY") from error
                self._generation_record = self._generation_before = None
                try:
                    old = load_unique(read_at(directory, "resume-generation.json", 4096))
                except FileNotFoundError:
                    old = None
                if old is not None:
                    if (type(old) is not dict or old.keys() != {"disk", "boot", "runtime", "id", "closed"}
                            or type(old["closed"]) is not bool):
                        raise Refused("LIMA_GENERATION_RECORD_INVALID")
                    self._generation_before = old
                    self._write_generation(old, closed=True)
                self.verify()
                if old and not old["closed"]:
                    self._generation_record = old
                write_atomic(self.home, self.dirty.name, b"An attempt may still be active. Read docs.\n")
                finished = []
                try:
                    yield finished
                finally:
                    if finished == [True]:
                        os.unlink(self.dirty)
                        os.fsync(directory)
                        if self._generation_record is not None:
                            self._write_generation(self._generation_record, closed=False)
            finally:
                os.close(fd)

    def run(self, job, attempt, source):
        begin = time.monotonic()
        command, key = workload(job, attempt)
        try:
            with source.open("rb") as stream:
                code, data = self.execute(command, job.seconds + 40, LOG_LIMIT + 128, stream)
            mark = ("\nLOCALCI_END_" + key + ":").encode()
            log, delimiter, suffix = data.rpartition(mark)
            if code or not delimiter or not re.fullmatch(rb"(0|[1-9][0-9]{0,2})\n", suffix):
                raise Refused("BACKEND_RESULT_UNCONFIRMED")
            actual = int(suffix)
            if job.container is not None and actual in {124, 125} and len(log) <= LOG_LIMIT:
                reason = ("[local-ci infrastructure] service job timed out\n" if actual == 124 else
                          "[local-ci infrastructure] service job infrastructure failure\n").encode()
                return ("infra", 125, (reason + log)[:LOG_LIMIT], int((time.monotonic() - begin) * 1000))
            if actual >= 128 or actual in {124, 125} or len(log) > LOG_LIMIT:
                raise Refused("BACKEND_TIMEOUT_OR_INVALID_RESULT")
            return ("pass" if actual == 0 else "fail", actual, log,
                    int((time.monotonic() - begin) * 1000))
        except (Refused, OSError) as error:
            msg = ("[local-ci infrastructure] " + str(error)).encode()[:LOG_LIMIT]
            return ("infra", 125, msg, int((time.monotonic() - begin) * 1000))
