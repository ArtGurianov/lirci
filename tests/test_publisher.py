from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from localci.github import AmbiguousWrite
from localci.intent import issue, transaction
from localci.model import Refused, canonical
from localci.publisher import CHECK_NAME, LEGACY_CHECK_NAME, deliver, delivery_lock


class ChecksDouble:
    def __init__(self, candidate):
        repository = {"id": candidate["repository_id"], "private": True}
        self.pr = {"state": "open", "number": candidate["pull_request"],
                   "base": {"sha": candidate["base_sha"], "ref": candidate["target_branch"], "repo": repository},
                   "head": {"sha": candidate["head_sha"], "ref": "topic", "repo": repository}}
        self.refs = {self.pr[key]["ref"]: self.pr[key]["sha"] for key in ("base", "head")}
        self.checks = {}
        self.creates = self.updates = 0
        self.create_fault = self.update_fault = None

    def pull(self, number):
        return deepcopy(self.pr)

    def branch_sha(self, name):
        return self.refs[name]

    def find(self, head, name):
        return [deepcopy(check) for check in self.checks.values()
                if check["head_sha"] == head and check["name"] == name]

    def create(self, body):
        self.creates += 1
        if self.create_fault == "before":
            raise AmbiguousWrite("TEST_RESPONSE_LOST")
        check = {"id": self.creates, "conclusion": None, "app": {"id": 42}, **body}
        self.checks[check["id"]] = check
        if self.create_fault == "after":
            raise AmbiguousWrite("TEST_RESPONSE_LOST")
        if self.create_fault == "head change":
            self.pr["head"]["sha"] = "e" * 40
        return deepcopy(check)

    def get(self, check_id):
        return deepcopy(self.checks[check_id])

    def update(self, check_id, body):
        self.updates += 1
        if self.update_fault == "before":
            raise AmbiguousWrite("TEST_RESPONSE_LOST")
        self.checks[check_id].update(body)
        if self.update_fault == "after":
            raise AmbiguousWrite("TEST_RESPONSE_LOST")
        return self.get(check_id)


class PublisherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.candidate = {"schema": 1, "repository_id": 1234, "target_branch": "main", "pull_request": 5,
                          "head_sha": "1" * 40, "base_sha": "2" * 40}
        self.config = {"repository_id": 1234, "app_id": 42, "installation_id": 12,
                       "target_branch": "main", "policy_sha256": "3" * 64}
        self.github = ChecksDouble(self.candidate)
        self.request = self.decision()

    def decision(self, verdict="eligible"):
        context = {"candidate": self.candidate, "policy_sha256": self.config["policy_sha256"]}
        request, attempt = issue(self.state, context, 100, 100)
        decision = {"schema": 1, "request_id": request, **context, "receipt_sha256": "4" * 64,
                    "decision": verdict, "failed_jobs": [] if verdict == "eligible" else ["smoke"],
                    "provenance": {"mode": "fresh", "attempt": attempt}}
        with transaction(self.state) as db:
            db.execute("UPDATE intents_v1 SET decision = ?, receipt_sha = ? WHERE request_id = ?",
                       (canonical(decision), decision["receipt_sha256"], request))
        return request

    def send(self, request=None, now=120):
        return deliver(self.state, self.config, request or self.request, self.github, clock=lambda: now)

    def test_delivery_is_idempotent(self):
        first = self.send()
        self.assertEqual(self.send(), first)
        self.assertEqual(first["conclusion"], "success")
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_public_repository_requires_explicit_public_configuration(self):
        repository = self.github.pr["base"]["repo"]
        repository.update(private=False, visibility="public")
        with self.assertRaisesRegex(Refused, "GITHUB_CANDIDATE_CHANGED"):
            self.send()
        self.assertEqual(self.github.creates, 0)
        self.config["repository_visibility"] = "public"
        self.assertEqual(self.send()["conclusion"], "success")

    def test_existing_beta_delivery_does_not_create_new_advisory_check(self):
        self.send()
        with transaction(self.state) as db:
            db.execute("UPDATE deliveries_v1 SET stream = ?", (
                f'{self.config["installation_id"]}/{self.config["app_id"]}/{self.config["repository_id"]}/{LEGACY_CHECK_NAME}',
            ))
        with self.assertRaisesRegex(Refused, "PUBLISHER_LEGACY_DELIVERY"):
            self.send()
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_head_or_base_changes_before_delivery(self):
        for field in ("head", "base"):
            with self.subTest(field=field):
                branch = self.github.pr[field]["ref"]
                initial = self.github.refs[branch]
                self.github.refs[branch] = "9" * 40
                with self.assertRaisesRegex(Refused, "GITHUB_CANDIDATE_CHANGED"):
                    self.send()
                self.github.refs[branch] = initial
        self.assertEqual((self.github.creates, self.github.updates), (0, 0))

    def test_head_changes_after_create_before_completion(self):
        self.github.create_fault = "head change"
        with self.assertRaisesRegex(Refused, "GITHUB_CANDIDATE_CHANGED"):
            self.send()
        self.assertEqual(self.github.checks[1]["status"], "in_progress")
        self.assertEqual(self.github.updates, 0)

    def test_create_response_lost_after_write_reconciles(self):
        self.github.create_fault = "after"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        self.assertEqual(self.send()["check_run_id"], 1)
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_create_response_lost_before_write_refuses_second_post(self):
        self.github.create_fault = "before"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        with self.assertRaisesRegex(Refused, "GITHUB_CREATE_UNRESOLVED"):
            self.send()
        self.assertEqual((self.github.creates, self.github.updates), (1, 0))

    def test_duplicate_after_ambiguous_create_blocks_completion(self):
        self.github.create_fault = "after"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        duplicate = {**self.github.get(1), "id": 2}
        self.github.checks[2] = duplicate
        with self.assertRaisesRegex(Refused, "GITHUB_CREATE_UNRESOLVED"):
            self.send()
        self.assertEqual(self.github.updates, 0)
        self.assertEqual(duplicate["name"], CHECK_NAME)

    def test_update_response_lost_after_write_uses_get(self):
        self.github.update_fault = "after"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        self.assertEqual(self.send()["check_run_id"], 1)
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_update_response_lost_before_write_retries_same_run(self):
        self.github.update_fault = "before"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        self.github.update_fault = None
        self.assertEqual(self.send()["check_run_id"], 1)
        self.assertEqual((self.github.creates, self.github.updates), (1, 2))

    def test_newer_failure_supersedes_old_success(self):
        latest = self.decision("refused")
        with self.assertRaisesRegex(Refused, "PUBLISHER_DECISION_SUPERSEDED"):
            self.send()
        self.assertEqual(self.send(latest)["conclusion"], "failure")

    def test_policy_change_and_expired_decision(self):
        with self.assertRaisesRegex(Refused, "PUBLISHER_DECISION_EXPIRED"):
            self.send(now=200)
        self.config["policy_sha256"] = "a" * 64
        with self.assertRaisesRegex(Refused, "PUBLISHER_DECISION_MISMATCH"):
            self.send()
        self.assertEqual(self.github.creates, 0)

    def test_second_publisher_refused_while_delivery_locked(self):
        with delivery_lock(self.state):
            with self.assertRaisesRegex(Refused, "PUBLISHER_BUSY"):
                self.send()
        self.assertEqual(self.github.creates, 0)

    def test_create_reconciliation_refuses_wrong_app_same_name_and_request(self):
        self.github.create_fault = "after"
        with self.assertRaises(AmbiguousWrite):
            self.send()
        self.github.checks[1]["app"]["id"] = self.config["app_id"] + 1
        with self.assertRaisesRegex(Refused, "GITHUB_CREATE_UNRESOLVED"):
            self.send()
        self.assertEqual((self.github.creates, self.github.updates), (1, 0))

    def test_known_check_cannot_change_source_even_if_completed_success(self):
        first = self.send()
        self.github.checks[first["check_run_id"]]["app"]["id"] = self.config["app_id"] + 1
        with self.assertRaisesRegex(Refused, "GITHUB_CHECK_IDENTITY_MISMATCH"):
            self.send()
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_eligible_decision_refuses_every_unsuccessful_terminal_conclusion(self):
        first = self.send()
        for conclusion in ("failure", "neutral", "skipped", "cancelled", "timed_out", "action_required",
                           "stale", "startup_failure"):
            with self.subTest(conclusion=conclusion):
                self.github.checks[first["check_run_id"]]["conclusion"] = conclusion
                with self.assertRaisesRegex(Refused, "GITHUB_CHECK_COMPLETION_UNCONFIRMED"):
                    self.send()
        self.assertEqual((self.github.creates, self.github.updates), (1, 1))

    def test_policy_rotation_on_same_head_refuses_old_decision_and_uses_a_new_run(self):
        old = self.send()
        self.config["policy_sha256"] = "a" * 64
        with self.assertRaisesRegex(Refused, "PUBLISHER_DECISION_MISMATCH"):
            self.send()
        updated = self.send(self.decision())
        self.assertEqual(updated["head_sha"], old["head_sha"])
        self.assertNotEqual(updated["check_run_id"], old["check_run_id"])
        self.assertEqual(self.github.get(old["check_run_id"])["conclusion"], "success")
