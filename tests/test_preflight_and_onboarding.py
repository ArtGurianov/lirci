"""Tests for doctor amd64_binfmt, read-only attest preflight, and vm onboarding."""
from contextlib import closing
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from localci import attestation, onboarding
from localci.__main__ import main
from localci.backend import Lima
from localci.model import Refused, digest
from test_backend import probe
from test_sealed_compat import Runtime, WORKFLOW
from test_sealed_evidence import Backend


ADAPTER = {
    "schema": 1,
    "workflow": "workflow.yml",
    "tools": {},
    "worker_image": "sha256:" + "a" * 64,
    "service_images": {},
    "resource_label": "test-ci",
    "repository": "test/source",
    "guest_docker": False,
    "cache": "",
    "reuse": ["producer"],
}

MANIFEST = """schema: 1
adapter: scripts/ci-local/lirci.json
profiles:
  default:
    parallel: 2
"""


def git(repo, *args):
    cmd = ["git", "-C", str(repo)]
    if args and args[0] == "commit":
        cmd += ["-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid"]
    return subprocess.check_output(cmd + list(args), text=True).strip()


class DoctorBinfmtAndOnboardingTests(unittest.TestCase):
    def test_doctor_reports_amd64_binfmt_and_clear_rosetta_refusal(self):
        rosetta_yaml = Path("vm/lima-rosetta.yaml.in").read_text().replace("@IMAGE_SHA256@", "d" * 64)
        rosetta_yaml = rosetta_yaml.replace("@IMMUTABLE_IMAGE_PATH@", "releases/noble/file.img")
        self.assertIn("/etc/binfmt.d/rosetta.conf", rosetta_yaml)
        self.assertIn("/etc/fstab", rosetta_yaml)
        mount = "/dev/root / ext4 rw 0 0\nvz-rosetta /mnt/lima-rosetta virtiofs ro,relatime 0 0\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            instance = root / ".local-ci-runner-lima/local-ci-v01"
            instance.mkdir(parents=True, mode=0o700)
            instance.parent.chmod(0o700)
            (instance / "lima.yaml").write_text(rosetta_yaml)
            with (patch("localci.backend.Path.home", return_value=root),
                  patch("localci.backend.platform.system", return_value="Darwin"),
                  patch("localci.backend.platform.machine", return_value="arm64"),
                  patch("localci.backend.shutil.which", return_value="/test/limactl"),
                  patch("localci.backend.bounded", return_value=(0, b"limactl version 2.3.1\n"))):
                backend = Lima()
                with patch.object(Lima, "execute", return_value=(41, b"LOCALCI_ROSETTA_BINFMT_DISABLED\n")):
                    with self.assertRaisesRegex(Refused, "LIMA_ROSETTA_BINFMT_DISABLED"):
                        backend.verify()
                with patch.object(Lima, "execute", return_value=(0, probe(mount, translator="a" * 64))):
                    info = backend.verify()
                    self.assertEqual(info["amd64_binfmt"], "rosetta")
                    self.assertIs(info["host_loopback"], False)

    def test_vm_init_parses_ubuntu_sums_validates_and_writes_private_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sums = root / "SHA256SUMS"
            sha = "e" * 64
            sums.write_text(
                f"{'f' * 64} *ubuntu-24.04-server-cloudimg-amd64.img\n"
                f"{sha} *ubuntu-24.04-server-cloudimg-arm64.img\n"
            )
            home = root / "private-lima"
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = main([
                    "--lima-home", str(home), "vm", "init",
                    "--profile", "rosetta",
                    "--from-ubuntu-sums", str(sums),
                    "--release-dir", "releases/noble/release-20260401",
                    "--cpus", "6", "--memory", "12GiB", "--disk", "60GiB",
                    "--dry-run",
                ])
            self.assertEqual(code, 0)
            dry = json.loads(buf.getvalue())
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["image_sha256"], sha)
            self.assertIn("cpus: 6\n", dry["config_yaml"])
            self.assertFalse(home.exists())

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = main([
                    "--lima-home", str(home), "vm", "init",
                    "--profile", "standard",
                    "--from-ubuntu-sums", str(sums),
                    "--release-dir", "releases/noble/release-20260401",
                ])
            self.assertEqual(code, 0)
            created = json.loads(buf.getvalue())
            self.assertFalse(created["started"])
            self.assertEqual(home.stat().st_mode & 0o777, 0o700)
            cfg = Path(created["config_file"])
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)

            # Second init on the same directory must refuse cleanly and leave existing config intact.
            existing_bytes = cfg.read_bytes()
            err = io.StringIO()
            with patch("sys.stderr", err):
                code = main([
                    "--lima-home", str(home), "vm", "init",
                    "--from-ubuntu-sums", str(sums),
                    "--release-dir", "releases/noble/release-20260401",
                ])
            self.assertEqual(code, 2)
            self.assertIn("VM_HOME_EXISTS", err.getvalue())
            self.assertEqual(cfg.read_bytes(), existing_bytes)

            # Status reports interrupted marker when present.
            (home / "interrupted").write_text("dirty\n")
            status = onboarding.vm_status(home)
            self.assertTrue(status["interrupted_marker"])
            self.assertIn("interrupted", status["next_step"])

    def test_packaged_vm_templates_match_repo_templates_and_gpg_verify(self):
        from importlib import resources as importlib_resources
        for name in ("lima.yaml.in", "lima-rosetta.yaml.in"):
            repo_bytes = (Path("vm") / name).read_bytes()
            pkg_bytes = importlib_resources.files("localci.vm_templates").joinpath(name).read_bytes()
            self.assertEqual(repo_bytes, pkg_bytes, f"packaged template {name} drifted from vm/{name}")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sums = root / "SHA256SUMS"
            sig = root / "SHA256SUMS.gpg"
            keyring = root / "canonical.gpg"
            sums.write_text(("a" * 64) + " *ubuntu-24.04-server-cloudimg-arm64.img\n")
            sig.write_bytes(b"fake-sig")
            keyring.write_bytes(b"fake-keyring")
            pinned_fpr = "D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
            fake_ok = subprocess.CompletedProcess(
                args=["gpg"], returncode=0,
                stdout=(
                    "[GNUPG:] GOODSIG 1A5D6C4C7DB87C81 Ubuntu Cloud Image Builder\n"
                    f"[GNUPG:] VALIDSIG {pinned_fpr} 2026-04-01 1775000000 0 4 0 1 8 00 {pinned_fpr}\n"
                ),
                stderr="",
            )
            fake_bad = subprocess.CompletedProcess(args=["gpg"], returncode=1, stdout="", stderr="BADSIG")

            # Missing --gpg-fingerprint with --verify-gpg must fail closed!
            err = io.StringIO()
            with patch("sys.stderr", err):
                code = main([
                    "vm", "init", "--dry-run", "--from-ubuntu-sums", str(sums),
                    "--verify-gpg", str(sig), "--release-dir", "releases/noble/release-20260401",
                ])
            self.assertEqual(code, 2)
            self.assertIn("VM_GPG_FINGERPRINT_REQUIRED", err.getvalue())

            # Matching pinned fingerprint + isolated keyring succeeds and passes hardened gpg flags.
            seen_argv = []

            def fake_run(argv, **kwargs):
                seen_argv.append(argv)
                return fake_ok

            with patch("localci.onboarding.shutil.which", return_value="/usr/bin/gpg"), \
                 patch("localci.onboarding.subprocess.run", side_effect=fake_run):
                buf = io.StringIO()
                with patch("sys.stdout", buf):
                    code = main([
                        "vm", "init", "--dry-run", "--from-ubuntu-sums", str(sums),
                        "--verify-gpg", str(sig), "--gpg-fingerprint", pinned_fpr.lower(),
                        "--gpg-keyring", str(keyring), "--release-dir", "releases/noble/release-20260401",
                    ])
                self.assertEqual(code, 0)
                out = json.loads(buf.getvalue())
                self.assertTrue(out["gpg_verified_by_lirci"])
                self.assertEqual(out["gpg_signer_fingerprint"], pinned_fpr)
                self.assertIn("--no-options", seen_argv[0])
                self.assertIn("--no-auto-key-retrieve", seen_argv[0])
                self.assertIn("--homedir", seen_argv[0])
                self.assertIn("--no-default-keyring", seen_argv[0])
                self.assertIn("--", seen_argv[0])

            # Mismatched fingerprint is refused BEFORE VM init!
            with patch("localci.onboarding.shutil.which", return_value="/usr/bin/gpg"), \
                 patch("localci.onboarding.subprocess.run", return_value=fake_ok):
                with self.assertRaises(Refused) as m_err:
                    onboarding.verify_gpg_signature(sums, sig, "0" * 40)
                self.assertIn("VM_GPG_FINGERPRINT_MISMATCH", str(m_err.exception))

            with patch("localci.onboarding.shutil.which", return_value="/usr/bin/gpg"), \
                 patch("localci.onboarding.subprocess.run", return_value=fake_bad):
                with self.assertRaises(Refused) as err_bad:
                    onboarding.verify_gpg_signature(sums, sig, pinned_fpr)
                self.assertIn("VM_GPG_VERIFICATION_FAILED", str(err_bad.exception))


class AttestPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "scripts/ci-local").mkdir(parents=True)
        (self.repo / "workflow.yml").write_bytes(WORKFLOW)
        (self.repo / "scripts/ci-local/lirci.json").write_text(json.dumps(ADAPTER))
        (self.repo / "lirci.yml").write_text(MANIFEST)
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "initial")
        self.base = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "app.txt").write_text("v2\n")
        git(self.repo, "add", "app.txt")
        git(self.repo, "commit", "-q", "-m", "change")
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.control = self.root / "control"
        self.control.mkdir(mode=0o700)
        self.state = self.control / "state"
        self.state.mkdir(mode=0o700)
        self.vm_home = self.root / "vm-home"
        self.vm_home.mkdir(mode=0o700)

    def _plan(self):
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            code = main([
                "compat", "plan", "--repo", str(self.repo),
                "--head", self.head, "--base", self.base,
                "--launcher", self.head, "--adapter", "scripts/ci-local/lirci.json",
            ])
        self.assertEqual(code, 0)
        return json.loads(buf.getvalue())

    def _write_inputs(self, *, reuse_inputs, backend_sha="b" * 64):
        plan = self._plan()
        ident = plan["identity_without_runtime"]
        wf_sha = digest((self.repo / "workflow.yml").read_bytes())
        policy = {
            "schema": 2,
            "repository": {"provider": "github", "id": 123, "target_branch": "main"},
            "compat": {"launcher": self.head, "adapter": "scripts/ci-local/lirci.json"},
            "workflow": {"path": "workflow.yml", "sha256": wf_sha, "plan_sha256": ident["plan_sha256"]},
            "execution": {"runner_sha256": ident["runner_sha256"], "backend_sha256": backend_sha},
            "required_jobs": ["producer", "consumer"],
            "protected_paths": {"workflow.yml": wf_sha},
            "max_age_seconds": 3600,
            "resume": {"max_depth": 3, "max_bytes": 16_000_000, "max_job_age_seconds": 3600, "inputs": reuse_inputs},
        }
        candidate = {
            "schema": 1,
            "repository_id": 123,
            "target_branch": "main",
            "pull_request": 7,
            "head_sha": self.head,
            "base_sha": self.base,
            "observed_at": 1_800_000_000,
        }
        policy_path = self.control / "policy.json"
        candidate_path = self.control / "candidate.json"
        policy_path.write_text(json.dumps(policy))
        candidate_path.write_text(json.dumps(candidate))
        policy_path.chmod(0o600)
        candidate_path.chmod(0o600)
        return policy_path, candidate_path

    def test_preflight_warns_on_empty_resume_inputs_and_inspects_parent_readonly(self):
        vm_home = self.vm_home

        class FakeBackend(Backend):
            home = vm_home
            runtime_generation = "gen-1"

            def __init__(self):
                super().__init__()
                self.fingerprint = "b" * 64

            def verify(self):
                return {"host_loopback": False, "amd64_binfmt": "rosetta", "runtime": {}}

        # 1. Empty resume.inputs triggers warning while adapter allows producer.
        policy_path, candidate_path = self._write_inputs(reuse_inputs={})
        buf = io.StringIO()
        with patch("sys.stdout", buf), patch("localci.attestation.time", return_value=1_800_000_010):
            code = main([
                "attest", "preflight", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", str(self.state),
            ], backend_factory=FakeBackend)
        self.assertEqual(code, 0)
        report = json.loads(buf.getvalue())
        self.assertTrue(report["ready"])
        self.assertEqual(report["reuse"]["adapter_reusable_jobs"], ["producer"])
        self.assertEqual(report["reuse"]["unconfigured_adapter_jobs"], ["producer"])
        self.assertTrue(any("EMPTY_RESUME_INPUTS" in w for w in report["warnings"]))
        # Preflight must never create the SQLite ledger!
        self.assertFalse((self.state / "intents.sqlite3").exists())

        # 2. Seal a failed attempt with producer allowed for reuse, then verify preflight --parent.
        policy_path, candidate_path = self._write_inputs(reuse_inputs={"producer": ["workflow.yml"]})

        class FailingConsumerRuntime(Runtime):
            def run_case(self, spec, attempt, blobs, inputs):
                if spec["node"]["id"] == "consumer":
                    return (
                        "fail", 1, b"boom\n", 10,
                        {"job": "consumer", "status": "fail", "steps": [{"step": "run", "status": "fail"}],
                         "outputs": {}, "artifacts": {}},
                    )
                return super().run_case(spec, attempt, blobs, inputs)

        buf = io.StringIO()
        with (patch("sys.stdout", buf),
              patch("localci.attestation.Runtime", FailingConsumerRuntime),
              patch("localci.attestation.time", return_value=1_800_000_010)):
            run_code = main([
                "attest", "run", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", str(self.state), "--trusted-code",
            ], backend_factory=FakeBackend)
        self.assertEqual(run_code, 1)
        parent_sha = json.loads(buf.getvalue())["receipt_sha256"]

        # Record full state directory snapshot & intents_v1 count before preflight to guarantee zero side effects.
        def state_snapshot():
            entries = {}
            for p in sorted(self.state.iterdir()):
                st = p.lstat()
                entries[p.name] = (st.st_ino, st.st_size, st.st_mtime_ns)
            return entries

        before_files = state_snapshot()
        with closing(sqlite3.connect(self.state / "intents.sqlite3")) as db:
            before_count = db.execute("SELECT COUNT(*) FROM intents_v1").fetchone()[0]

        gen_path = self.vm_home / "resume-generation.json"
        gen_path.write_text(json.dumps({
            "id": "gen-1", "closed": False, "runtime": "b" * 64, "disk": [1, 2, 3], "boot": "boot-1"
        }))
        gen_path.chmod(0o600)
        buf = io.StringIO()
        with patch("sys.stdout", buf), patch("localci.attestation.time", return_value=1_800_000_050):
            pf_code = main([
                "attest", "preflight", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", str(self.state), "--parent", parent_sha,
            ], backend_factory=FakeBackend)
        self.assertEqual(pf_code, 0)
        pf = json.loads(buf.getvalue())
        self.assertTrue(pf["advisory_only"])
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["parent"]["status"], "compatible")
        self.assertEqual(pf["parent"]["reusable_jobs"], ["producer"])
        self.assertEqual(pf["parent"]["execute_jobs"], ["optional", "consumer"])
        self.assertEqual(pf["vm"]["amd64_binfmt"], "rosetta")

        # Zero filesystem side effects (no -wal/-shm files, unchanged mtime/size/inode, unchanged row count).
        self.assertEqual(before_files, state_snapshot())
        self.assertFalse((self.state / "intents.sqlite3-wal").exists())
        self.assertFalse((self.state / "intents.sqlite3-shm").exists())
        with closing(sqlite3.connect(self.state / "intents.sqlite3")) as db:
            after_count = db.execute("SELECT COUNT(*) FROM intents_v1").fetchone()[0]
        self.assertEqual(before_count, after_count)

        # Preflight parity: actual attest resume executes the exact predicted jobs and reuses producer!
        called_jobs = []

        class PassingRuntime(Runtime):
            def run_case(self, spec, attempt, blobs, inputs):
                called_jobs.append(spec["node"]["id"])
                return super().run_case(spec, attempt, blobs, inputs)

        buf = io.StringIO()
        with (patch("sys.stdout", buf),
              patch("localci.attestation.Runtime", PassingRuntime),
              patch("localci.attestation.time", return_value=1_800_000_060)):
            resume_code = main([
                "attest", "resume", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", str(self.state), "--parent", parent_sha, "--trusted-code",
            ], backend_factory=FakeBackend)
        self.assertEqual(resume_code, 0)
        resumed = json.loads(buf.getvalue())
        self.assertEqual(resumed["provenance"]["reused"], sorted(pf["parent"]["reusable_jobs"]))
        self.assertEqual(
            sorted(set(pf["jobs"]) - set(resumed["provenance"]["reused"])),
            sorted(pf["parent"]["execute_jobs"]),
        )
        self.assertEqual(resumed["provenance"]["executed"], ["consumer"])
        self.assertNotIn("producer", called_jobs)
        self.assertIn("consumer", called_jobs)

        # 3. Closed generation blocks preflight with LIMA_GENERATION_CLOSED + EVIDENCE_GENERATION_MISMATCH.
        gen_path.write_text(json.dumps({
            "id": "gen-1", "closed": True, "runtime": "b" * 64, "disk": [1, 2, 3], "boot": "boot-1"
        }))
        gen_path.chmod(0o600)
        buf = io.StringIO()
        with patch("sys.stdout", buf), patch("localci.attestation.time", return_value=1_800_000_050):
            closed_code = main([
                "attest", "preflight", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", str(self.state), "--parent", parent_sha,
            ], backend_factory=FakeBackend)
        self.assertEqual(closed_code, 1)
        closed_pf = json.loads(buf.getvalue())
        self.assertFalse(closed_pf["ready"])
        self.assertIn("LIMA_GENERATION_CLOSED", closed_pf["blockers"])
        self.assertEqual(closed_pf["parent"]["status"], "incompatible")
        self.assertEqual(closed_pf["parent"]["reason"], "EVIDENCE_GENERATION_MISMATCH")

        # Restore open generation and test relative --state path!
        gen_path = self.vm_home / "resume-generation.json"
        gen_path.write_text(json.dumps({
            "id": "gen-1", "closed": False, "runtime": "b" * 64, "disk": [1, 2, 3], "boot": "boot-1"
        }))
        gen_path.chmod(0o600)
        rel_state = os.path.relpath(self.state, os.getcwd())
        buf = io.StringIO()
        with patch("sys.stdout", buf), patch("localci.attestation.time", return_value=1_800_000_050):
            rel_code = main([
                "attest", "preflight", "--repo", str(self.repo),
                "--policy", str(policy_path), "--candidate", str(candidate_path),
                "--state", rel_state, "--parent", parent_sha,
            ], backend_factory=FakeBackend)
        self.assertEqual(rel_code, 0)

        # 4. Mismatched backend fingerprint blocks preflight with exit 1.
        bad_policy, _ = self._write_inputs(reuse_inputs={"producer": ["workflow.yml"]}, backend_sha="c" * 64)
        buf = io.StringIO()
        with patch("sys.stdout", buf), patch("localci.attestation.time", return_value=1_800_000_050):
            bad_code = main([
                "attest", "preflight", "--repo", str(self.repo),
                "--policy", str(bad_policy), "--candidate", str(candidate_path),
                "--state", str(self.state),
            ], backend_factory=FakeBackend)
        self.assertEqual(bad_code, 1)
        bad_pf = json.loads(buf.getvalue())
        self.assertFalse(bad_pf["ready"])
        self.assertIn("POLICY_BACKEND_MISMATCH", bad_pf["blockers"])


if __name__ == "__main__":
    unittest.main()
