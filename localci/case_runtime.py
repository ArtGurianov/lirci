"""Transfer exact worker/source bytes and receive fixed-name evidence from Lima."""
from contextlib import contextmanager
import io
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import time

from . import attachments
from .cases import job_details
from .isolation import resource_namespace
from .model import Refused, canonical
from .receipt import LOG_LIMIT, load_unique
from .source import git, git_env
from .worker import CONTROL_LIMIT

BUNDLE_LIMIT = 400 * 1024 * 1024
ROOT_COMMAND = "sudo -n env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "


@contextmanager
def git_bundle(repo, sha):
    with tempfile.TemporaryDirectory(prefix="lirci-git-") as directory:
        root = Path(directory)
        objects, output = root / "git", root / "bundle"
        env = git_env()
        subprocess.run(["git", "init", "--bare", "-q", str(objects)], check=True, timeout=15, env=env)
        subprocess.run([*git(objects, "fetch", "--no-tags", "--no-write-fetch-head", str(repo.resolve()),
                             f"{sha}:refs/heads/candidate")], check=True, timeout=150, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        subprocess.run(git(objects, "bundle", "create", str(output), "refs/heads/candidate"),
                       check=True, timeout=120, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if output.stat().st_size > BUNDLE_LIMIT:
            raise Refused("COMPAT_GIT_BUNDLE_LIMIT")
        yield output


def package_files():
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for path in sorted(Path(__file__).parent.glob("*.py")):
            tar.add(path, arcname="localci/" + path.name, recursive=False)
    return output.getvalue()


class Runtime:
    def __init__(self, backend, root, profile):
        self.backend = backend
        self.root = root
        self.profile = profile

    def execute(self, script, size=8192, timeout=30, stdin=None):
        command = ROOT_COMMAND + "/bin/bash --noprofile --norc -ceu " + shlex.quote(script)
        return self.backend.execute(command, timeout, size, stdin)

    def checked(self, script, *, size=8192, timeout=30, stdin=None):
        code, output = self.execute(script, size, timeout, stdin)
        if code:
            raise Refused("COMPAT_GUEST_FAILED: " + output.decode("utf-8", "replace")[-800:])
        return output

    def send(self, destination, data, *, timeout=60):
        with tempfile.TemporaryFile() as stream:
            stream.write(data)
            stream.seek(0)
            self.checked(f"umask 077; cat > {shlex.quote(destination)}", timeout=timeout, stdin=stream)

    def receive(self, file, size):
        return self.checked("test -f " + shlex.quote(file) + "; test ! -L " + shlex.quote(file)
                            + f"; head -c {size + 1} {shlex.quote(file)}", size=size)

    def stage(self, source):
        root = shlex.quote(self.root)
        self.checked(f"umask 077; mkdir {root} {root}/runner")
        self.send(f"{self.root}/runner.tar", package_files())
        with source.open("rb") as stream:
            self.checked(f"umask 077; cat > {root}/source.bundle", timeout=180, stdin=stream)
        self.checked(f"umask 077; tar -xf {root}/runner.tar -C {root}/runner; "
                     f"git -c core.hooksPath=/dev/null clone --quiet --bare {root}/source.bundle {root}/source.git; "
                     f"git -C {root}/source.git remote remove origin", timeout=150)
        for ref in [self.profile["worker_image"], *self.profile["service_images"].values()]:
            self.checked("docker --host unix:///run/docker.sock image inspect --format '{{.Id}}' "
                         + shlex.quote(ref))
        cache = self.profile["cache"]
        if cache:
            self.checked("docker --host unix:///run/docker.sock volume create " + shlex.quote(cache))

    def dispose(self):
        self.checked("rm -rf -- " + shlex.quote(self.root))

    def run_case(self, spec, attempt, blob_dir, inputs):
        started = time.monotonic()
        jid = spec["node"]["id"]
        namespace = resource_namespace(attempt, jid)
        directory = f"{self.root}/{jid}"
        try:
            self.checked("umask 077; mkdir " + shlex.quote(directory))
            for dep, files in inputs.items():
                for label, info in files.items():
                    path = directory + "/inputs/" + dep + "/" + "/".join(attachments.safe_name(label))
                    parent = str(Path(path).parent)
                    self.checked("umask 077; mkdir -p " + shlex.quote(parent))
                    self.send(path, attachments.verified(blob_dir, info))
            self.send(directory + "/spec.json", canonical(spec | {"runtime": self.profile, "attempt": attempt}))
            argv = ["env", f"PYTHONPATH={self.root}/runner", "/usr/bin/python3", "-B", "-m", "localci.case_guest",
                    self.root, directory, namespace]
            code, output = self.execute(shlex.join(argv), LOG_LIMIT, spec["node"]["timeout"] * 60 + 300)
            if code not in (0, 1):
                raise Refused("COMPAT_WORKER_INFRA: " + output.decode("utf-8", "replace")[-1600:])
            status = "pass" if code == 0 else "fail"
            metadata = job_details(load_unique(self.receive(directory + "/out/result.json", CONTROL_LIMIT)), jid, status)
            log = self.receive(directory + "/out/worker.log", LOG_LIMIT)
            blobs = metadata["artifacts"]
            if blobs:
                blob_dir.mkdir(mode=0o700, exist_ok=True)
            for label, info in blobs.items():
                data = self.receive(directory + "/out/files/" + "/".join(attachments.safe_name(label)), info["size"])
                attachments.publish(data, blob_dir, info)
            return status, code, log, int((time.monotonic() - started) * 1000), metadata
        except (Refused, OSError, subprocess.SubprocessError) as error:
            return ("infra", 125, str(error).encode()[:LOG_LIMIT], int((time.monotonic() - started) * 1000), None)
