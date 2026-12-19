from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

from localci.backend import Lima, bounded, check_probe, profile, workload
from localci.model import Job, Refused, Step


def probe(mounts, security=(), translator=None):
    info = json.dumps({"OSType": "linux", "Architecture": "aarch64", "ID": "demo",
                       "ServerVersion": "1", "SecurityOptions": security})
    prefix = f"{translator}  /mnt/lima-rosetta/rosetta\n" if translator is not None else ""
    return (prefix + "LOCALCI_PROBE_V1\n" + "0" * 32 + "\n" + info +
            "\ngithub.com/docker/buildx v0.1 fixture\nLOCALCI_MOUNTS\n" + mounts).encode()


class BackendTests(unittest.TestCase):
    def test_configuration_allows_only_plain_dedicated_vm(self):
        text = Path("vm/lima.yaml.in").read_text().replace("@IMAGE_SHA256@", "d" * 64)
        text = text.replace("@IMMUTABLE_IMAGE_PATH@", "noble/file.img")
        profile(text.encode())
        for after in (text.replace("plain: true", "plain: false"),
                      text.replace("mounts: []", "mounts: [{location: /tmp}]"),
                      text.replace("forwardAgent: false", "forwardAgent: true"),
                      text.replace("sha256:", ""), text + "\nportForwards: []\n",
                      text.replace("loadDotSSHPubKeys: false", "loadDotSSHPubKeys: 0")):
            with self.assertRaises(Refused):
                profile(after.encode())

    def test_host_loopback_setting_is_optional_and_must_be_boolean_false(self):
        for path in ("vm/lima.yaml.in", "vm/lima-rosetta.yaml.in"):
            text = Path(path).read_text().replace("@IMAGE_SHA256@", "d" * 64)
            self.assertIs(profile(text.encode())["networkOpts"]["hostLoopback"], False)
            legacy = text.replace("networkOpts:\n  hostLoopback: false\n", "")
            self.assertNotIn("networkOpts", profile(legacy.encode()))
            for value in ("true", "0", "null", '"false"', "false\n  other: false"):
                with self.subTest(path=path, value=value), self.assertRaisesRegex(Refused, "networkOpts"):
                    profile(text.replace("hostLoopback: false", f"hostLoopback: {value}").encode())

    def test_doctor_checks_lima_version_before_reporting_host_loopback_disabled(self):
        text = Path("vm/lima.yaml.in").read_text().replace("@IMAGE_SHA256@", "d" * 64)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            instance = root / ".local-ci-runner-lima/local-ci-v01"
            instance.mkdir(parents=True, mode=0o700)
            instance.parent.chmod(0o700)
            config = instance / "lima.yaml"
            config.write_text(text)
            with (patch("localci.backend.Path.home", return_value=root),
                  patch("localci.backend.platform.system", return_value="Darwin"),
                  patch("localci.backend.platform.machine", return_value="arm64"),
                  patch("localci.backend.shutil.which", return_value="/test/limactl"),
                  patch("localci.backend.bounded") as version,
                  patch.object(Lima, "execute", return_value=(0, probe("/dev/root / ext4 rw 0 0\n"))) as shell):
                backend = Lima()
                version.return_value = (0, b"limactl version 2.2.0\n")
                with self.assertRaisesRegex(Refused, "requires Lima 2.3"):
                    backend.verify()
                shell.assert_not_called()
                version.return_value = (0, b"limactl version 2.3.1\n")
                self.assertIs(backend.verify()["host_loopback"], False)
                config.write_text(text.replace("networkOpts:\n  hostLoopback: false\n", ""))
                version.return_value = (0, b"limactl version 2.2.0\n")
                self.assertNotIn("host_loopback", backend.verify())

    def test_probe_rejects_host_share_missing_mounts_rootless_engine(self):
        check_probe(probe("/dev/root / ext4 rw 0 0\n"))
        for raw in (probe("/dev/root / ext4 rw 0 0\nhome /mnt virtiofs rw 0 0\n"),
                    probe(""), probe("/dev/root / ext4 rw 0 0\n", ("name=rootless",))):
            with self.assertRaises(Refused):
                check_probe(raw)

    def test_rosetta_profile_is_explicit_and_keeps_plain_config_checks(self):
        text = Path("vm/lima-rosetta.yaml.in").read_text().replace("@IMAGE_SHA256@", "d" * 64)
        text = text.replace("@IMMUTABLE_IMAGE_PATH@", "noble/file.img")
        self.assertEqual(profile(text.encode())["rosetta"], {"enabled": True, "binfmt": False})
        for change in (
            text.replace("enabled: true", "enabled: 1"),
            text.replace("binfmt: false", "binfmt: true"),
            text.replace("mounts: []", "mounts: [{location: /tmp, writable: false}]"),
            text.replace("forwardAgent: false", "forwardAgent: true"),
            text.replace("plain: true", "plain: false"),
            text + "\nportForwards: []\n",
        ):
            with self.subTest(change=change), self.assertRaises(Refused):
                profile(change.encode())

    def test_rosetta_probe_requires_one_read_only_runtime_mount(self):
        root = "/dev/root / ext4 rw 0 0\n"
        mount = "vz-rosetta /mnt/lima-rosetta virtiofs ro,relatime 0 0\n"
        translator = "a" * 64
        runtime = check_probe(probe(root + mount, translator=translator), rosetta=True)
        self.assertEqual(runtime["rosetta_sha256"], translator)
        with self.assertRaises(Refused):
            check_probe(probe(root + mount))
        for mounts in (
            root,
            root + mount.replace("ro,relatime", "rw,relatime"),
            root + mount.replace("ro,relatime", "ro,rw"),
            root + mount.replace("vz-rosetta", "home"),
            root + mount.replace("/mnt/lima-rosetta", "/mnt/other"),
            root + mount.replace("virtiofs", "9p"),
            root + mount + mount,
            root + mount + "home /mnt/home virtiofs ro 0 0\n",
            root + mount + "/dev/other /mnt/lima-rosetta/other ext4 ro 0 0\n",
        ):
            with self.subTest(mounts=mounts), self.assertRaises(Refused):
                check_probe(probe(mounts, translator=translator), rosetta=True)
        with self.assertRaises(Refused):
            check_probe(probe(root + mount, translator="invalid"), rosetta=True)

    def test_output_budget_and_watchdog(self):
        for code, seconds, expected in (("print('x' * 50)", 3, "BACKEND_LOG_LIMIT"),
                                        ("import time; time.sleep(2)", 0.15, "BACKEND_WATCHDOG")):
            with self.assertRaisesRegex(Refused, expected):
                bounded([sys.executable, "-c", code], os.environ, seconds, 32)

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses GNU timeout and tar")
    def test_real_guest_shell_wrapper_on_synthetic_archive(self):
        stream = BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            body = b"hello from exact archive"
            info = tarfile.TarInfo("sample")
            info.size = len(body)
            archive.addfile(info, BytesIO(body))
        job = Job("synthetic", (), 10, (
            Step("first", "test \"$(cat sample)\" = 'hello from exact archive'; printf '%s\\n' \"$VAR\"",
                 {"VAR": "literal exit 42; remains data"}),
            Step("second", "exit 42", {})), {})
        shell, nonce = workload(job, "c" * 32)
        result = subprocess.run(["bash", "-c", shell], input=stream.getvalue(), capture_output=True,
                                timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"literal exit 42; remains data", result.stdout)
        self.assertTrue(result.stdout.endswith(f"LOCALCI_END_{nonce}:42\n".encode()))
