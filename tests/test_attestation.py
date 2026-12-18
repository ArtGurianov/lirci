from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
from time import time
import unittest
from unittest.mock import patch

from localci.__main__ import arguments, main
from localci.attestation import dispatch, fresh_receipt
from localci.model import Refused, digest, exact_plan_id
from localci.receipt import checkpoint
from localci.source import runner_digest
from localci.workflow import parse
from test_cli import Fake
from test_workflow import DEMO


class AttestationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.repo, self.state = root / "repo", root / "state"
        self.repo.mkdir()
        self.state.mkdir(mode=0o700)
        self.policy_file, self.candidate_file = root / "policy.json", root / "candidate.json"
        self.git("init", "-q")
        (self.repo / "proof").write_text("committed\n")
        self.base = self.commit()
        self.workflow = self.repo / "demo.yml"
        self.workflow.write_bytes(DEMO)
        self.head = self.commit()
        self.policy = {"schema": 1, "repository": {"provider": "github", "id": 123, "target_branch": "main"},
                       "workflow": {"path": "demo.yml", "sha256": digest(DEMO),
                                    "plan_sha256": exact_plan_id(parse(DEMO))},
                       "execution": {"runner_sha256": runner_digest(), "backend_sha256": "d" * 64},
                       "required_jobs": ["verify", "tests--1", "tests--2", "gate"],
                       "protected_paths": {"proof": digest(b"committed\n")}, "max_age_seconds": 300}
        self.candidate = {"schema": 1, "repository_id": 123, "target_branch": "main", "pull_request": 1,
                          "head_sha": self.head, "base_sha": self.base, "observed_at": int(time())}
        self.write_inputs()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
                 "-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid", "commit", "-qm", "Synthetic")
        return self.git("rev-parse", "HEAD")

    def write_inputs(self):
        for path, data in [(self.policy_file, self.policy), (self.candidate_file, self.candidate)]:
            path.write_text(json.dumps(data))
            path.chmod(0o600)

    def args(self, action, *options):
        return ["attest", action, "--repo", str(self.repo), "--state", str(self.state),
                "--policy", str(self.policy_file), "--candidate", str(self.candidate_file), *options]

    def cli(self, options, code=0, fake=None, refusal=None):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            actual = main(options, backend_factory=lambda: fake)
        self.assertEqual(actual, code, out.getvalue() + err.getvalue())
        if refusal:
            self.assertIn(refusal, err.getvalue())
            self.assertEqual(out.getvalue(), "")
        return json.loads(out.getvalue()) if out.getvalue() else None

    def run_fresh(self):
        return self.cli(self.args("run", "--trusted-code"), fake=Fake())

    def verify_request(self, run, **expect):
        return self.cli(self.args("verify", "--request", run["request_id"]), **expect)

    def test_fresh_run_and_replay(self):
        run = self.run_fresh()
        result = self.verify_request(run)
        self.assertEqual(result["decision"], "eligible")
        self.assertEqual(result["execution_identity"]["sha"], self.head)
        self.assertEqual(result["execution_identity"]["base"], self.base)
        self.assertEqual(result["receipt_sha256"], run["receipt_sha256"])
        self.assertEqual(result["provenance"]["mode"], "fresh")
        self.verify_request(run, code=2, refusal="RUN_INTENT_REPLAY")

    def test_changed_command_with_same_jobs(self):
        changed = DEMO.replace(b"echo ok", b"echo altered")
        self.assertNotEqual(changed, DEMO)
        self.assertEqual([job.id for job in parse(DEMO).jobs], [job.id for job in parse(changed).jobs])
        self.workflow.write_bytes(changed)
        self.candidate["head_sha"] = self.commit()
        self.policy["workflow"]["sha256"] = digest(changed)
        self.write_inputs()
        self.cli(self.args("run", "--trusted-code"), code=2, refusal="POLICY_PLAN_MISMATCH")

    def test_changed_protected_payload_with_identical_workflow(self):
        (self.repo / "proof").write_text("changed\n")
        self.candidate["head_sha"] = self.commit()
        self.write_inputs()
        self.cli(self.args("run", "--trusted-code"), code=2, refusal="POLICY_PROTECTED_PATH_MISMATCH")

    def test_changed_policy(self):
        run = self.run_fresh()
        self.policy["max_age_seconds"] += 1
        self.write_inputs()
        self.verify_request(run, code=2, refusal="RUN_INTENT_CONTEXT_CHANGED")

    def test_partial_or_resumed_receipt(self):
        run = self.run_fresh()
        directory = self.state / run["request_id"]
        receipt = json.loads((directory / "results.json").read_text())
        identity, attempt = receipt["identity"], receipt["attempt"]
        rows = {row["job"]: row for row in receipt["results"]}
        checkpoint(directory, identity, attempt, rows, False)
        self.verify_request(run, code=2, refusal="RECEIPT_INCOMPLETE")
        rows["verify"]["reused_from"] = "a" * 32
        checkpoint(directory, identity, attempt, rows, True)
        with self.assertRaisesRegex(Refused, "RESUMED_EVIDENCE_REFUSED"):
            fresh_receipt(directory, parse(DEMO), identity, attempt)

    def test_tampered_but_structurally_valid_receipt(self):
        run = self.run_fresh()
        directory = self.state / run["request_id"]
        receipt = json.loads((directory / "results.json").read_text())
        rows = {row["job"]: row for row in receipt["results"]}
        rows["verify"]["elapsed_ms"] += 1
        checkpoint(directory, receipt["identity"], receipt["attempt"], rows, True)
        self.verify_request(run, code=2, refusal="RUN_INTENT_RECEIPT_CHANGED")

    def test_incompatible_runtime_stops_before_jobs(self):
        fake = Fake()
        fake.fingerprint = "b" * 64
        self.cli(self.args("run", "--trusted-code"), code=2, fake=fake, refusal="POLICY_BACKEND_MISMATCH")
        self.assertEqual(fake.called, [])
        self.assertTrue(fake.finished)

    def test_head_or_base_changes(self):
        run = self.run_fresh()
        for key in ("head_sha", "base_sha"):
            with self.subTest(key=key):
                original = self.candidate[key]
                self.candidate[key] = "a" * 40
                self.write_inputs()
                self.verify_request(run, code=2, refusal="RUN_INTENT_CONTEXT_CHANGED")
                self.candidate[key] = original

    def test_newer_failure_supersedes_older_success(self):
        older = self.run_fresh()
        latest = self.cli(self.args("run", "--trusted-code"), code=1, fake=Fake(fail="tests--2"))
        self.verify_request(older, code=2, refusal="RUN_INTENT_SUPERSEDED")
        decision = self.verify_request(latest, code=1)
        self.assertEqual(decision["decision"], "refused")
        self.assertIn("tests--2", decision["failed_jobs"])

    def test_expired_intent_even_with_refreshed_candidate(self):
        run = self.run_fresh()
        self.candidate["observed_at"] += 301
        self.write_inputs()
        args = arguments(self.args("verify", "--request", run["request_id"]), "lirci")
        with self.assertRaisesRegex(Refused, "RUN_INTENT_EXPIRED"):
            dispatch(args, None, clock=lambda: self.candidate["observed_at"])

    def test_concurrent_verification_issues_one_decision(self):
        run = self.run_fresh()
        args = arguments(self.args("verify", "--request", run["request_id"]), "lirci")

        def verify_once():
            try:
                result, _ = dispatch(args, None)
                return result["decision"]
            except Refused as error:
                return str(error)

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(lambda _: verify_once(), range(2)), ["eligible", "RUN_INTENT_REPLAY"])

    def test_policy_inside_candidate_checkout(self):
        self.policy_file = self.repo / "policy.json"
        self.write_inputs()
        self.cli(self.args("run", "--trusted-code"), code=2, refusal="TRUSTED_INPUT_INSIDE_CANDIDATE")
