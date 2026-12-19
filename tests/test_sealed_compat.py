import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from localci import attachments, compat_cli
from localci.intent import transaction
from localci.model import Refused, digest
import test_sealed_evidence


WORKFLOW = b"""name: sealed worker
on: pull_request
jobs:
  producer:
    runs-on: ubuntu-latest
    outputs:
      scope: ${{ steps.result.outputs.scope }}
    steps:
      - id: result
        run: echo scope=full >> "$GITHUB_OUTPUT"
  consumer:
    runs-on: ubuntu-latest
    needs: producer
    if: needs.producer.outputs.scope == 'full'
    steps:
      - run: test -f "$LIRCI_INPUT_ARTIFACTS/producer/proof/output.txt"
  optional:
    runs-on: ubuntu-latest
    if: github.event_name == 'push'
    steps:
      - run: exit 99
"""


class Runtime:
    data = b"immutable output"
    blob = {"size": len(data), "sha256": digest(data)}

    def __init__(self, backend, root, profile):
        self.backend = backend

    def stage(self, source):
        assert source.is_file()

    def dispose(self):
        pass

    def run_case(self, spec, attempt, blobs, inputs):
        job = spec["node"]["id"]
        self.backend.called.append(job)
        status = "fail" if job == self.backend.fail else "pass"
        outputs, files = {}, {}
        if job == "producer":
            outputs = {"scope": "full"}
            blobs.mkdir(mode=0o700, exist_ok=True)
            attachments.publish(self.data, blobs, self.blob)
            files = {"proof/output.txt": self.blob}
        else:
            assert spec["needs"]["producer"]["outputs"]["scope"] == "full"
            assert attachments.verified(blobs, inputs["producer"]["proof/output.txt"]) == self.data
        details = {"job": job, "status": status, "outputs": outputs,
                   "artifacts": files, "steps": [{"step": job, "status": status}]}
        return status, 1 if status == "fail" else 0, job.encode(), 1, details


class SealedCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.sealed = test_sealed_evidence.SealedEvidenceTests()
        self.addCleanup(self.sealed.doCleanups)
        self.sealed.setUp()
        sealed, fixture = self.sealed, self.sealed.fixture
        fixture.workflow.write_bytes(WORKFLOW)
        adapter = "scripts/ci-local/lirci.json"
        (fixture.repo / adapter).parent.mkdir(parents=True)
        (fixture.repo / adapter).write_text(json.dumps({
            "schema": 1, "workflow": "demo.yml", "tools": {"node": [], "python": []},
            "worker_image": "sha256:" + "a" * 64, "service_images": {}, "resource_label": "sealed-test",
            "repository": "test/fixture", "guest_docker": False, "cache": "", "reuse": ["producer"],
        }))
        head = fixture.commit()
        fixture.candidate["head_sha"] = head
        policy = sealed.policy
        policy["compat"] = {"launcher": head, "adapter": adapter}
        args = SimpleNamespace(repo=fixture.repo, head=head, base=fixture.base, checkout=None,
                               event="pull_request", base_ref="main", **policy["compat"])
        _, _, identity, _, _ = compat_cli.prepare(args)
        policy["workflow"].update(sha256=digest(WORKFLOW), plan_sha256=identity["plan_sha256"])
        policy["required_jobs"] = ["producer", "consumer"]
        policy["resume"]["inputs"] = {"producer": ["proof"]}
        fixture.write_inputs()
        worker = patch("localci.attestation.Runtime", Runtime)
        worker.start()
        self.addCleanup(worker.stop)

    def test_artifacts_survive_resume_and_optional_skip(self):
        first, _ = self.sealed.attempt(fail="consumer", status=1)
        original = self.sealed.read(first)
        (self.sealed.state / first["request_id"]).rename(self.sealed.state / "original-directory")
        resumed, called = self.sealed.attempt(parent=first)
        self.assertEqual(called, ["consumer"])
        result = self.sealed.verify(resumed)
        self.assertEqual((result["decision"], result["provenance"]["reused"]), ("eligible", ["producer"]))
        readback = self.sealed.read(resumed)
        self.assertEqual(original["origins"]["producer"], readback["origins"]["producer"])
        self.assertEqual(readback["receipt"]["jobs"]["optional"]["status"], "skipped")

    def test_corrupt_blob_refuses_ancestor_before_execution(self):
        first, _ = self.sealed.attempt(fail="consumer", status=1)
        with transaction(self.sealed.state) as db:
            db.execute("UPDATE evidence_logs_v2 SET data = ? WHERE sha = ?", (b"corrupt", Runtime.blob["sha256"]))
        backend = test_sealed_evidence.Backend()
        with self.assertRaisesRegex(Refused, "EVIDENCE_LOG_UNAVAILABLE"):
            self.sealed.attempt(parent=first, backend=backend)
        self.assertEqual(backend.called, [])

    def test_required_job_cannot_be_skipped(self):
        self.sealed.policy["required_jobs"].append("optional")
        self.sealed.fixture.write_inputs()
        run, _ = self.sealed.attempt(status=1)
        decision = self.sealed.call("verify", "--request", run["request_id"], status=1)
        self.assertEqual(decision["failed_jobs"], ["optional"])

    def test_policy_cannot_reuse_case_the_launcher_did_not_approve(self):
        self.sealed.policy["resume"]["inputs"]["consumer"] = ["proof"]
        self.sealed.fixture.write_inputs()
        with self.assertRaisesRegex(Refused, "POLICY_COMPAT_REUSE_NOT_APPROVED"):
            self.sealed.attempt()
