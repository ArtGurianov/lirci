from contextlib import contextmanager, redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock

from localci.__main__ import main
from test_workflow import DEMO


class Fake:
    """Only for tests. Reads each immutable archive as a real backend thread would."""
    def __init__(self, fail=None, infra=False):
        self.fingerprint = "d" * 64
        self.fail, self.infra = fail, infra
        self.called, self.finished = [], None
        self.live, self.maxlive = 0, 0
        self.lock = threading.Lock()

    @contextmanager
    def lease(self):
        finish = []
        try:
            yield finish
        finally:
            self.finished = finish == [True]

    def run(self, job, attempt, source):
        with self.lock:
            self.called.append(job.id)
            self.live += 1
            self.maxlive = max(self.maxlive, self.live)
        try:
            with tarfile.open(source, "r:") as tar:
                assert tar.extractfile("proof").read() == b"committed\n"
            time.sleep(0.06)
            if job.id == self.fail:
                return ("infra", 125, b"simulated transport refusal", 2) if self.infra else (
                    "fail", 42, b"synthetic assertion failed", 2)
            return "pass", 0, b"synthetic pass", 2
        finally:
            with self.lock:
                self.live -= 1


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "demo").mkdir()
        (self.repo / "demo/workflow.yml").write_bytes(DEMO)
        (self.repo / "proof").write_text("committed\n")
        self.git("add", "demo/workflow.yml", "proof")
        self.git("-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid",
                 "commit", "-qm", "Synthetic source")
        self.sha = self.git("rev-parse", "HEAD").strip()
        (self.repo / "proof").write_text("changed working tree\n")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True)

    def cli_args(self, action, *more):
        return [action, "--repo", str(self.repo), "--sha", self.sha,
                "--workflow", "demo/workflow.yml", *more]

    def run_with(self, fake, args, expected):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args, backend_factory=lambda: fake)
        self.assertEqual(code, expected, out.getvalue() + err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_plan_real_entry_point_uses_committed_workflow(self):
        path = self.repo / "demo/workflow.yml"
        path.write_text("invalid working tree\n")
        result = subprocess.run([sys.executable, "-m", "localci", *self.cli_args("plan")],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["identity_without_runtime"]["sha"], self.sha)
        self.assertEqual(plan["jobs"][-1]["needs"], ["tests--1", "tests--2"])

    def test_selects_an_explicit_dedicated_lima_directory(self):
        private_lima = self.root / "separate-lima"
        backend = Mock(fingerprint="d" * 64)
        backend.verify.return_value = {"instance": "local-ci-v01"}
        factory = Mock(return_value=backend)
        with redirect_stdout(io.StringIO()):
            code = main(["--lima-home", str(private_lima), "doctor"], backend_factory=factory)
        self.assertEqual(code, 0)
        factory.assert_called_once_with(home=private_lima)
        backend.verify.assert_called_once()

    def test_failed_job_then_resume_and_offline_inspect(self):
        first = self.root / "first"
        fake = Fake(fail="tests--2")
        out, _ = self.run_with(fake, self.cli_args("run", "--out", str(first),
                               "--parallel", "2", "--trusted-code"), 1)
        self.assertIn("gate: blocked", out)
        self.assertEqual(fake.maxlive, 2)
        self.assertTrue(fake.finished)
        again = self.root / "again"
        success = Fake()
        out, _ = self.run_with(success, self.cli_args("resume", "--out", str(again),
                               "--receipt", str(first), "--trusted-code"), 0)
        self.assertEqual(success.called, ["tests--2", "gate"])
        self.assertIn("verify: pass reused", out)
        self.assertIn("tests--1: pass reused", out)
        self.assertNotIn("reused", [line for line in out.splitlines() if line.startswith("gate:")][0])
        out, _ = self.run_with(None, self.cli_args("inspect", "--receipt", str(again), "--json"), 0)
        self.assertTrue(json.loads(out)["complete"])

    def test_inspect_exports_verified_receipt_without_overwrite(self):
        path = self.root / "run"
        out = self.root / "portable"
        self.run_with(Fake(), self.cli_args("run", "--out", str(path), "--trusted-code"), 0)
        self.run_with(None, self.cli_args("inspect", "--receipt", str(path), "--export", str(out)), 0)
        self.assertEqual((path / "results.json").read_bytes(), (out / "results.json").read_bytes())
        _, err = self.run_with(None, self.cli_args("inspect", "--receipt", str(path),
                               "--export", str(out)), 2)
        self.assertIn("File exists", err)

    def test_refuse_modified_checkpoint_before_dispatch(self):
        first = self.root / "first"
        self.run_with(Fake(), self.cli_args("run", "--out", str(first), "--trusted-code"), 0)
        (first / "verify.log").write_bytes(b"edited")
        follow = Fake()
        path = self.root / "new"
        _, err = self.run_with(follow, self.cli_args("resume", "--out", str(path),
                               "--receipt", str(first), "--trusted-code"), 2)
        self.assertIn("LOG_CHANGED", err)
        self.assertTrue(follow.finished)
        self.assertFalse(follow.called)
        self.assertFalse(path.exists())

    def test_infrastructure_stops_dispatch(self):
        fake = Fake(fail="verify", infra=True)
        first = self.root / "first"
        out, err = self.run_with(fake, self.cli_args("run", "--out", str(first),
                                 "--parallel", "1", "--trusted-code"), 2)
        self.assertEqual(fake.called, ["verify"])
        self.assertFalse(fake.finished)
        self.assertIn("complete=true", out)  # all descendants have a trustworthy blocked status
        self.assertIn("manual recovery", err)

    def test_trust_flag_required(self):
        fake = Fake()
        _, err = self.run_with(fake, self.cli_args("run", "--out", str(self.root / "run")), 2)
        self.assertIn("TRUSTED_CODE_CONFIRMATION_REQUIRED", err)
        self.assertFalse(fake.called)

    def test_incompatible_base_before_backend(self):
        fake = Fake()
        _, err = self.run_with(fake, self.cli_args("run", "--out", str(self.root / "run"),
                               "--base", "a" * 40, "--trusted-code"), 2)
        self.assertIn("LOCAL_COMMIT_REQUIRED", err)
        self.assertFalse(fake.called)

    def test_plan_refuses_workflow_omitted_in_archive(self):
        (self.repo / ".gitattributes").write_text("demo/workflow.yml export-ignore\n")
        self.git("add", ".gitattributes")
        self.git("-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid",
                 "commit", "-qm", "Export rule")
        self.sha = self.git("rev-parse", "HEAD").strip()
        _, err = self.run_with(None, self.cli_args("plan"), 2)
        self.assertIn("WORKFLOW_ARCHIVE_MISMATCH", err)
