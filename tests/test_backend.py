from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

from localci.backend import bounded, check_probe, profile, workload
from localci.model import Job, Refused, Step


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

    def test_probe_rejects_host_share_missing_mounts_rootless_engine(self):
        def probe(mounts, security=()):
            info = json.dumps({"OSType": "linux", "Architecture": "aarch64", "ID": "demo",
                               "ServerVersion": "1", "SecurityOptions": security})
            return ("LOCALCI_PROBE_V1\n" + "0" * 32 + "\n" + info +
                    "\ngithub.com/docker/buildx v0.1 fixture\nLOCALCI_MOUNTS\n" + mounts).encode()
        check_probe(probe("/dev/root / ext4 rw 0 0\n"))
        for raw in (probe("/dev/root / ext4 rw 0 0\nhome /mnt virtiofs rw 0 0\n"),
                    probe(""), probe("/dev/root / ext4 rw 0 0\n", ("name=rootless",))):
            with self.assertRaises(Refused):
                check_probe(raw)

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
