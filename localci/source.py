"""Bind to local Git object bytes without executing project scripts."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import tarfile
import tempfile
import threading

from .model import Refused, SHA1, digest

SOURCE_LIMIT = 256 * 1024 * 1024
PATH_PART = re.compile(r"[A-Za-z0-9._-]{1,100}")


def workflow_path(value):
    p = PurePosixPath(value)
    if (len(value) > 255 or p.is_absolute() or str(p) != value or not p.parts or len(p.parts) > 8
            or any(bit in {".", ".."} or not PATH_PART.fullmatch(bit) for bit in p.parts)
            or p.suffix not in {".yml", ".yaml"}):
        raise Refused("WORKFLOW_PATH_INVALID")
    return value


def git(repo, *args):
    return ["git", "--no-replace-objects", "-C", str(repo), "-c", "core.attributesFile=/dev/null", *args]


def git_env():
    return {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"}


def prove(repo, sha, base):
    for value in (sha,) if base is None else (sha, base):
        if not SHA1.fullmatch(value):
            raise Refused("FULL_SHA1_REQUIRED: supply a 40-character commit (not a branch or tag)")
        s = subprocess.run(git(repo, "rev-parse", "--verify", value + "^{commit}"),
                           env=git_env(), capture_output=True, timeout=15)
        if s.returncode or s.stdout.strip() != value.encode():
            raise Refused("LOCAL_COMMIT_REQUIRED")
    if base is not None and subprocess.run(
        git(repo, "merge-base", "--is-ancestor", base, sha), env=git_env(),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    ).returncode:
        raise Refused("BASE_NOT_ANCESTOR")


def workflow_bytes(repo, sha, name):
    name = workflow_path(name)
    spec = f"{sha}:{name}"
    result = subprocess.run(git(repo, "cat-file", "-s", spec), env=git_env(),
                            capture_output=True, timeout=15)
    try:
        size = int(result.stdout)
    except ValueError:
        size = 0
    if result.returncode or not 1 <= size <= 128 * 1024:
        raise Refused("WORKFLOW_NOT_FOUND_OR_TOO_LARGE")
    blob = subprocess.run(git(repo, "cat-file", "blob", spec), env=git_env(),
                          capture_output=True, timeout=15)
    if blob.returncode or len(blob.stdout) != size:
        raise Refused("WORKFLOW_BLOB_INVALID")
    return blob.stdout


def archive(repo, sha, output):
    # Recoverable temp file, never extracted on the host. A capped native Git tar stream.
    cmd = git(repo, "archive", "--format=tar", sha)
    h, size = hashlib.sha256(), 0
    with subprocess.Popen(cmd, env=git_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        def stop():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        timer = threading.Timer(90, stop)
        timer.start()
        try:
            while chunk := proc.stdout.read(1024 * 1024):
                size += len(chunk)
                if size > SOURCE_LIMIT:
                    raise Refused("SOURCE_ARCHIVE_LIMIT")
                h.update(chunk)
                output.write(chunk)
            if proc.wait(timeout=5) or size == 0:
                raise Refused("SOURCE_ARCHIVE_FAILED")
        finally:
            timer.cancel()
            if proc.poll() is None:
                stop()
                proc.wait(timeout=5)
    return h.hexdigest()


@contextmanager
def snapshot(repo, sha, base, name, workflow):
    # Every parallel worker opens an independent file descriptor and sees the whole archive.
    with tempfile.TemporaryDirectory(prefix="localci-source-") as directory:
        path = Path(directory) / "commit.tar"
        with path.open("wb") as output:
            archive_sha = archive(repo, sha, output)
        try:
            with tarfile.open(path, mode="r:") as tar:
                info = tar.getmember(name)
                if not info.isfile() or info.size != len(workflow):
                    raise Refused("WORKFLOW_ARCHIVE_MISMATCH")
                with tar.extractfile(info) as entry:
                    if entry.read(len(workflow) + 1) != workflow:
                        raise Refused("WORKFLOW_ARCHIVE_MISMATCH")
        except (tarfile.TarError, KeyError) as error:
            raise Refused("WORKFLOW_ARCHIVE_MISMATCH") from error
        yield path, archive_sha


def runner_digest():
    package = Path(__file__).parent
    entries = [(p.name, digest(p.read_bytes())) for p in sorted(package.glob("*.py"))]
    return digest(repr(entries).encode("ascii"))
