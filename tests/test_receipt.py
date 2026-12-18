import json
from pathlib import Path
import tempfile
import unittest

from localci.model import Refused
from localci.receipt import (LOG_LIMIT, checkpoint, log_name, store_log, verify, write_atomic)
from localci.workflow import parse
from test_workflow import DEMO


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.plan = parse(DEMO)
        self.identity = {"sha": "a" * 40, "base": "b" * 40, "workflow": "demo/workflow.yml",
                         **{key: "c" * 64 for key in ("workflow_sha256", "source_sha256",
                            "runner_sha256", "plan_sha256", "backend_sha256")}}
        self.attempt = "d" * 32
        self.row = {}
        for job in self.plan.jobs:
            self.row[job.id] = {"job": job.id, "status": "pass", "code": 0, "elapsed_ms": 1,
                                "log": store_log(self.path, job.id, b"job log"),
                                "reused_from": None}
        self.save()

    def save(self, complete=True):
        checkpoint(self.path, self.identity, self.attempt, self.row, complete)

    def test_valid(self):
        data, rows, logs = verify(self.path, self.plan, self.identity)
        self.assertTrue(data["complete"])
        self.assertEqual(list(rows), list(self.row))
        self.assertEqual(logs["verify"], b"job log")

    def test_missing_result_rejected(self):
        del self.row["gate"]
        (self.path / log_name("gate")).unlink()
        self.save()
        with self.assertRaisesRegex(Refused, "INCOMPLETE"):
            verify(self.path, self.plan, self.identity)
        self.save(False)
        verify(self.path, self.plan, self.identity, allow_partial=True)

    def test_corrupted_log_rejected(self):
        (self.path / log_name("gate")).write_bytes(b"edited")
        with self.assertRaisesRegex(Refused, "LOG_CHANGED"):
            verify(self.path, self.plan, self.identity)

    def test_incompatible_identity_rejected(self):
        for field in ("sha", "base", "workflow", "workflow_sha256", "source_sha256",
                      "runner_sha256", "plan_sha256", "backend_sha256"):
            expected = {**self.identity, field: "another identity"}
            with self.subTest(field=field), self.assertRaisesRegex(Refused, "IDENTITY_MISMATCH"):
                verify(self.path, self.plan, expected)

    def test_duplicate_and_unknown_results_rejected(self):
        receipt = self.path / "results.json"
        data = json.loads(receipt.read_text())
        data["results"][-1] = data["results"][0]
        write_atomic(self.path, "results.json", json.dumps(data).encode())
        with self.assertRaisesRegex(Refused, "UNKNOWN_OR_DUPLICATE"):
            verify(self.path, self.plan, self.identity)
        data["results"][-1] = {**data["results"][0], "job": "unplanned"}
        write_atomic(self.path, "results.json", json.dumps(data).encode())
        with self.assertRaisesRegex(Refused, "UNKNOWN_OR_DUPLICATE"):
            verify(self.path, self.plan, self.identity)

    def test_duplicate_json_key_rejected(self):
        content = (self.path / "results.json").read_bytes()
        write_atomic(self.path, "results.json", b'{"schema":1,' + content[1:])
        with self.assertRaisesRegex(Refused, "DUPLICATE_KEY"):
            verify(self.path, self.plan, self.identity)

    def test_unexpected_and_missing_files_rejected(self):
        write_atomic(self.path, "extra.log", b"unexpected log")
        with self.assertRaisesRegex(Refused, "UNEXPECTED_FILE"):
            verify(self.path, self.plan, self.identity)
        (self.path / "extra.log").unlink()
        (self.path / log_name("gate")).unlink()
        with self.assertRaisesRegex(Refused, "FILE_REFUSED"):
            verify(self.path, self.plan, self.identity)

    def test_oversized_log_rejected(self):
        path = self.path / log_name("gate")
        with path.open("wb") as fd:
            fd.truncate(LOG_LIMIT + 1)
        with self.assertRaisesRegex(Refused, "SIZE_LIMIT"):
            verify(self.path, self.plan, self.identity)

    def test_nonregular_log_rejected(self):
        log = self.path / log_name("gate")
        log.unlink()
        log.mkdir()
        with self.assertRaisesRegex(Refused, "UNSAFE_FILE"):
            verify(self.path, self.plan, self.identity)

    def test_contradictory_dependency_rejected(self):
        self.row["verify"].update(status="fail", code=1)
        self.save()
        with self.assertRaisesRegex(Refused, "DEPENDENCY_INCONSISTENT"):
            verify(self.path, self.plan, self.identity)
