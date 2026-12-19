from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import os
from pathlib import Path
import subprocess
import sys
from time import time
import unittest
from unittest.mock import patch

from localci import evidence
from localci.__main__ import arguments
from localci.attestation import dispatch
from localci.backend import INSTANCE, Lima
from localci.intent import transaction
from localci.model import Refused, canonical, digest
from localci.publisher import deliver
from localci.receipt import load_unique
import test_attestation
from test_cli import Fake
from test_publisher import ChecksDouble


class Backend(Fake):
    runtime_generation = "e" * 32

    def generation(self):
        return self.runtime_generation

    def confirm_generation(self):
        pass


class SealedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_attestation.AttestationTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.state = self.fixture.state
        self.policy = self.fixture.policy
        self.policy["schema"] = 2
        self.policy["resume"] = {"max_depth": 3, "max_bytes": 100_000, "max_job_age_seconds": 45,
                                 "inputs": {job: [] for job in self.policy["required_jobs"]}}
        self.now = self.fixture.candidate["observed_at"]
        self.fixture.write_inputs()

    def call(self, action, *options, backend=None, status=0):
        args = arguments(self.fixture.args(action, *options), "lirci")
        output, code = dispatch(args, lambda: backend, clock=lambda: self.now)
        self.assertEqual(code, status)
        return output

    def attempt(self, *, parent=None, fail=None, status=0, backend=None):
        backend = backend or Backend(fail)
        options = ["--parent", parent["receipt_sha256"]] if parent else []
        return self.call("resume" if parent else "run", *options, "--trusted-code", backend=backend,
                         status=status), backend.called

    def read(self, attempt):
        return self.call("evidence", "--request", attempt["request_id"])

    def verify(self, attempt):
        return self.call("verify", "--request", attempt["request_id"])

    def test_external_delivery_reconciles_ambiguous_write_and_checks_provider(self):
        from localci.external_checks import deliver as deliver_external

        self.policy["repository"]["provider"] = "gitlab"
        self.fixture.candidate["provider"] = "gitlab"
        self.fixture.write_inputs()
        run, _ = self.attempt()
        decision = self.verify(run)
        request = run["request_id"]
        config = {"provider": "gitlab", "repository_id": 123, "target_branch": "main",
                  "policy_sha256": decision["policy_sha256"]}

        class LostResponse:
            row = None
            creates = 0

            def verify(self, candidate):
                return "topic"

            def inspect(self, sha, ref, name):
                return self.row

            def create(self, sha, ref, name, eligible):
                self.creates += 1
                self.row = (123, "success")
                raise Refused("ADVISORY_RESPONSE_UNCONFIRMED")

            def validate(self, row, sha, ref, name, eligible):
                if row is None:
                    raise Refused("ADVISORY_STATUS_MISMATCH")
                return row

        service = LostResponse()
        with self.assertRaisesRegex(Refused, "PUBLISHER_DECISION_MISMATCH"):
            deliver_external(self.state, {**config, "provider": "bitbucket"}, request, service,
                             clock=lambda: self.now)
        with self.assertRaisesRegex(Refused, "ADVISORY_RESPONSE_UNCONFIRMED"):
            deliver_external(self.state, config, request, service, clock=lambda: self.now)
        result = deliver_external(self.state, config, request, service, clock=lambda: self.now)
        self.assertEqual((result["status_id"], service.creates), (123, 1))
        service.row = None
        with self.assertRaisesRegex(Refused, "ADVISORY_STATUS_MISMATCH"):
            deliver_external(self.state, config, request, service, clock=lambda: self.now)
        self.assertEqual(service.creates, 1)

    def replace_receipt(self, attempt, mutate):
        request = attempt["request_id"]
        with transaction(self.state) as db:
            raw = db.execute("SELECT receipt FROM evidence_v2 WHERE request_id = ?", (request,)).fetchone()[0]
            receipt = load_unique(raw)
            mutate(receipt)
            raw = canonical(receipt)
            sha = digest(raw)
            db.execute("UPDATE evidence_v2 SET authorization = ?, receipt = ?, sha = ? WHERE request_id = ?",
                       (canonical(receipt["authorization"]), raw, sha, request))
            db.execute("UPDATE intents_v1 SET receipt_sha = ? WHERE request_id = ?", (sha, request))
        return {**attempt, "receipt_sha256": sha}

    def test_multi_attempt_provenance_and_age(self):
        before, _ = self.attempt(fail="tests--2", status=1)
        initial = self.read(before)
        self.now += 20
        after, calls = self.attempt(parent=before)
        self.assertCountEqual(calls, ["tests--2", "gate"])
        self.assertEqual(after["provenance"]["reused"], ["tests--1", "verify"])
        self.assertEqual(self.read(after)["origins"]["verify"], initial["origins"]["verify"])
        self.now += 20
        repeated, calls = self.attempt(parent=after)
        self.assertEqual(calls, [])
        self.assertEqual(self.read(repeated)["origins"]["verify"], initial["origins"]["verify"])
        self.now += 5
        with self.assertRaisesRegex(Refused, "EVIDENCE_JOB_EXPIRED"):
            self.verify(repeated)
        refreshed, calls = self.attempt(parent=repeated)
        self.assertCountEqual(calls, self.policy["required_jobs"])
        self.assertEqual(self.verify(refreshed)["decision"], "eligible")

    def test_downstream_reruns_when_successful_upstream_has_mutable_inputs(self):
        del self.policy["resume"]["inputs"]["tests--2"]
        self.fixture.write_inputs()
        first, _ = self.attempt()
        resumed, calls = self.attempt(parent=first)
        self.assertCountEqual(calls, ["tests--2", "gate"])
        self.assertEqual(self.verify(resumed)["provenance"]["reused"], ["tests--1", "verify"])

    def test_failed_upstream_and_blocked_descendants_are_never_reused(self):
        first, calls = self.attempt(fail="verify", status=1)
        self.assertEqual(calls, ["verify"])
        resumed, calls = self.attempt(parent=first)
        self.assertCountEqual(calls, self.policy["required_jobs"])
        self.assertEqual(resumed["provenance"]["reused"], [])

    def test_every_identity_dimension_is_checked(self):
        first, _ = self.attempt()
        changed = Backend()
        changed.runtime_generation = "f" * 32
        with self.assertRaisesRegex(Refused, "EVIDENCE_IDENTITY_MISMATCH"):
            self.attempt(parent=first, backend=changed)
        self.assertEqual(changed.called, [])
        with transaction(self.state) as db:
            contract = evidence.request_contract(db, first["request_id"])
            for field in contract["identity"]:
                with self.subTest(field=field):
                    replaced = deepcopy(contract)
                    replaced["identity"][field] = "different"
                    with self.assertRaisesRegex(Refused, "EVIDENCE_IDENTITY_MISMATCH"):
                        evidence.read_chain(db, first["receipt_sha256"], replaced, self.now)
        self.policy["max_age_seconds"] += 1
        self.fixture.write_inputs()
        with self.assertRaisesRegex(Refused, "EVIDENCE_IDENTITY_MISMATCH"):
            self.attempt(parent=first)

    def test_unavailable_or_corrupt_ancestor_refuses_publisher_before_delivery(self):
        first, _ = self.attempt()
        second, _ = self.attempt(parent=first)
        decision = self.verify(second)
        candidate = decision["candidate"]
        config = {"app_id": 42, "installation_id": 1, "repository_id": candidate["repository_id"],
                  "target_branch": candidate["target_branch"], "policy_sha256": decision["policy_sha256"]}
        github = ChecksDouble(candidate)
        with transaction(self.state) as db:
            db.execute("UPDATE evidence_v2 SET receipt = ? WHERE request_id = ?", (b"{}", first["request_id"]))
        with self.assertRaisesRegex(Refused, "EVIDENCE_RECEIPT_DIGEST"):
            deliver(self.state, config, second["request_id"], github, clock=lambda: self.now)
        with transaction(self.state) as db:
            db.execute("UPDATE evidence_v2 SET receipt = NULL WHERE request_id = ?", (first["request_id"],))
        with self.assertRaisesRegex(Refused, "EVIDENCE_SEAL_UNAVAILABLE"):
            deliver(self.state, config, second["request_id"], github, clock=lambda: self.now)
        self.assertEqual(github.creates, 0)

    def test_publisher_rechecks_current_attestation_and_is_idempotent(self):
        parent, _ = self.attempt()
        run, _ = self.attempt(parent=parent)
        result = self.verify(run)
        config = {"app_id": 42, "installation_id": 1, "repository_id": 123, "target_branch": "main",
                  "policy_sha256": result["policy_sha256"]}
        github = ChecksDouble(result["candidate"])
        first = deliver(self.state, config, run["request_id"], github, clock=lambda: self.now)
        self.assertEqual(first, deliver(self.state, config, run["request_id"], github, clock=lambda: self.now))
        self.assertEqual(first["conclusion"], "success")
        self.assertEqual((github.creates, github.updates), (1, 1))
        self.now += 45
        with self.assertRaisesRegex(Refused, "EVIDENCE_JOB_EXPIRED"):
            deliver(self.state, config, run["request_id"], github, clock=lambda: self.now)

    def test_restart_rejects_missing_log_blob(self):
        run, _ = self.attempt()
        with transaction(self.state) as db:
            db.execute("DELETE FROM evidence_logs_v2")
        with self.assertRaisesRegex(Refused, "EVIDENCE_LOG_UNAVAILABLE"):
            self.read(run)

    def test_wrong_job_wrong_dependency_and_future_timestamp_are_refused(self):
        first, _ = self.attempt()
        after, _ = self.attempt(parent=first)
        alterations = ((lambda value: value["jobs"]["verify"]["origin"].update(job="gate"), "REUSE_PROVENANCE"),
                       (lambda value: value["jobs"]["gate"]["dependencies"].update({"tests--1": "0" * 64}),
                        "DEPENDENCIES"),
                       (lambda value: value["jobs"]["verify"].update(origin={"kind": "executed",
                                                                               "completed_at": self.now + 1}),
                        "EXECUTION_TIME"))
        original = self.read(after)["receipt"]
        for mutate, reason in alterations:
            with self.subTest(reason=reason):
                forged = self.replace_receipt(after, mutate)
                with self.assertRaisesRegex(Refused, "EVIDENCE_" + reason):
                    self.read(forged)
                self.replace_receipt(after, lambda receipt: receipt.update(deepcopy(original)))

    def test_parent_order_multiple_parent_depth_and_byte_limits(self):
        parent, _ = self.attempt()
        second, _ = self.attempt(parent=parent)
        reversed_chain = self.replace_receipt(parent, lambda value: value["authorization"].update(
            parent=second["receipt_sha256"]))
        with self.assertRaisesRegex(Refused, "EVIDENCE_PARENT_ORDER"):
            self.read(reversed_chain)
        several = self.replace_receipt(parent, lambda value: value["authorization"].update(
            parent=[second["receipt_sha256"], parent["receipt_sha256"]]))
        with self.assertRaisesRegex(Refused, "EVIDENCE_CYCLE_OR_ADDRESS"):
            self.read(several)
        # A true cycle cannot be assembled without a digest inconsistency.
        with transaction(self.state) as db:
            db.execute("UPDATE evidence_v2 SET sha = ? WHERE request_id = ?",
                       (parent["receipt_sha256"], parent["request_id"]))
            db.execute("UPDATE intents_v1 SET receipt_sha = ? WHERE request_id = ?",
                       (parent["receipt_sha256"], parent["request_id"]))
        with self.assertRaisesRegex(Refused, "EVIDENCE_RECEIPT_DIGEST"):
            self.read(parent)
        self.policy["resume"]["max_depth"] = 1
        self.fixture.write_inputs()
        first, _ = self.attempt()
        second, _ = self.attempt(parent=first)
        with self.assertRaisesRegex(Refused, "EVIDENCE_DEPTH_LIMIT"):
            self.attempt(parent=second)
        self.policy["resume"]["max_bytes"] = 50
        self.fixture.write_inputs()
        with self.assertRaisesRegex(Refused, "EVIDENCE_SEAL_UNAVAILABLE_OR_SIZE_LIMIT"):
            self.attempt()

    def test_atomic_seal_across_process_termination(self):
        repo_root = Path(__file__).absolute().parents[1]
        for interrupt in ("before", "after"):
            script = '''
import os, sys
from localci import evidence
from localci.__main__ import arguments
from localci.attestation import dispatch
from test_sealed_evidence import Backend
original = evidence.seal
def exit_after_seal(*args, **kwargs):
    result = original(*args, **kwargs)
    if sys.argv[1] == "before":
        os._exit(73)
    return result
evidence.seal = exit_after_seal
dispatch(arguments(sys.argv[2:], "lirci"), Backend)
os._exit(74)
'''
            args = self.fixture.args("run", "--trusted-code")
            completed = subprocess.run([sys.executable, "-c", script, interrupt, *args], cwd=repo_root,
                                       env={**os.environ, "PYTHONPATH": str(repo_root / "tests")},
                                       capture_output=True, timeout=15)
            self.assertEqual(completed.returncode, 73 if interrupt == "before" else 74, completed.stderr)
            with transaction(self.state) as db:
                request = db.execute("SELECT request_id FROM intents_v1 ORDER BY seq DESC LIMIT 1").fetchone()[0]
                self.assertEqual(db.execute("SELECT count(*) FROM evidence_logs_v2").fetchone()[0],
                                 0 if interrupt == "before" else 1)
            self.now = int(time())
            if interrupt == "before":
                with self.assertRaisesRegex(Refused, "RUN_INTENT_UNSEALED"):
                    self.verify({"request_id": request})
            else:
                self.assertEqual(self.verify({"request_id": request})["decision"], "eligible")

    def test_latest_intent_only_with_concurrent_evaluation(self):
        first, _ = self.attempt()
        current, _ = self.attempt(parent=first)
        with self.assertRaisesRegex(Refused, "RUN_INTENT_SUPERSEDED"):
            self.verify(first)

        def attempt_verify(_):
            try:
                return self.verify(current)["decision"]
            except Refused as refused:
                return str(refused)

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(attempt_verify, range(2)), ["eligible", "RUN_INTENT_REPLAY"])

    def test_lima_generation_stays_closed_on_uncertain_recovery(self):
        backend = object.__new__(Lima)
        backend.home = self.state
        backend.dirty = self.state / "interrupted"
        backend.fingerprint = "d" * 64
        instance = self.state / INSTANCE
        instance.mkdir()
        disk = instance / "disk"
        disk.touch()
        with patch.object(backend, "verify"), patch.object(backend, "execute", return_value=(
                0, b"11111111-2222-3333-4444-555555555555\n")):
            with backend.lease() as finish:
                original = backend.generation()
                finish.append(True)
            with backend.lease():
                self.assertEqual(backend.generation(), original)
                # Simulate interruption, with no clean acknowledgement.
            backend.dirty.unlink()
            with backend.lease() as finish:
                with self.assertRaisesRegex(Refused, "LIMA_GENERATION_CLOSED"):
                    backend.generation()
                finish.append(True)
            disk.rename(instance / "old-disk")
            disk.touch()
            with backend.lease() as finish:
                self.assertNotEqual(backend.generation(), original)
                finish.append(True)
