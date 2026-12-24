from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.parse import unquote

from localci import batch
from localci.__main__ import main
from localci.model import canonical, digest
from test_sealed_compat import Runtime, WORKFLOW
from test_sealed_evidence import Backend


class BatchTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q", "--initial-branch=main")
        for key, value in (("user.name", "Batch Test"), ("user.email", "batch@example.invalid"),
                           ("core.hooksPath", "/dev/null"), ("commit.gpgsign", "false")):
            self.git("config", key, value)
        (self.repo / "workflow.yml").write_bytes(WORKFLOW)
        adapter = self.repo / "scripts/ci-local/lirci.json"
        adapter.parent.mkdir(parents=True)
        adapter.write_text(json.dumps({
            "schema": 1, "workflow": "workflow.yml", "tools": {}, "worker_image": "sha256:" + "a" * 64,
            "service_images": {}, "resource_label": "batch-test", "repository": "test/source",
            "guest_docker": False, "cache": "", "reuse": ["producer"],
        }))
        self.shared = self.repo / "shared"
        self.lines = list("abcdefghijklmnop")
        self.shared.write_text("\n".join(self.lines) + "\n")
        self.base = self.commit("main")
        self.git("switch", "-qc", "feature/first")
        self.edit_line(1, "first")
        self.first = self.commit("first")
        self.git("switch", "-qc", "feature/second", self.base)
        self.edit_line(14, "second")
        self.second = self.commit("second")
        self.git("switch", "-qc", "integration", self.first)
        self.git("cherry-pick", self.second)
        self.head = self.git("rev-parse", "HEAD")
        self.branches = {"main": self.base, "feature/first": self.first, "feature/second": self.second,
                         "integration": self.head}
        self.pulls = {10: self.pull(10, "main", "integration"), 11: self.pull(11, "main", "feature/first"),
                      12: self.pull(12, "main", "feature/second")}
        provider = patch.object(batch, "get", side_effect=self.get)
        provider.start()
        self.addCleanup(provider.stop)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True,
                                       stderr=subprocess.PIPE).strip()

    def commit(self, label):
        self.git("add", ".")
        self.git("commit", "-qm", label, "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def edit_line(self, index, value):
        lines = self.shared.read_text().splitlines()
        lines[index] = value
        self.shared.write_text("\n".join(lines) + "\n")

    def pull(self, number, base, head):
        def branch(ref):
            return {"ref": ref, "sha": self.branches[ref], "repo": {"id": 123, "full_name": "test/source"}}
        return {"number": number, "state": "open", "base": branch(base), "head": branch(head)}

    def get(self, endpoint):
        prefix, section, value = endpoint.rsplit("/", 2)
        self.assertEqual(prefix, "repos/test/source")
        if section == "pulls":
            return deepcopy(self.pulls[int(value)])
        self.assertEqual(section, "branches")
        ref = unquote(value)
        return {"name": ref, "commit": {"sha": self.branches[ref]}}

    def cli(self, action, *options, status=0, backend_factory=None):
        backend_factory = backend_factory or Mock(side_effect=AssertionError("unexpected backend"))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["batch", action, "--repo", str(self.repo), *map(str, options)], backend_factory)
        self.assertEqual(code, status, err.getvalue())
        return json.loads(out.getvalue()) if out.getvalue() else err.getvalue()

    def plan(self, *members, status=0, squash_last=False):
        flags = [value for number in members or (11, 12) for value in ("--pr", number)]
        if squash_last:
            flags.append("--squash-last")
        return self.cli("plan", "--github-repo", "test/source", "--integration-pr", 10, *flags, status=status)

    def saved(self):
        manifest = self.plan()
        path = self.root / "batch.json"
        path.write_text(json.dumps(manifest))
        path.chmod(0o600)
        return manifest, path

    def review(self, path, *options, out="receipt", **kwargs):
        return self.cli("review", "--batch-file", path, "--launcher", self.base,
                        "--out", self.root / out, "--trusted-code", *options, **kwargs)

    def update_integration(self, head):
        self.branches["integration"] = head
        self.pulls[10] = self.pull(10, "main", "integration")

    def test_exact_package_only_and_diagnostic_checkpoint_recovery(self):
        manifest, path = self.saved()
        self.assertEqual(manifest["members"][1]["commits"], [{
            "source": self.second, "rebased": self.head, "tree": self.git("rev-parse", "HEAD^{tree}"),
        }])
        first, retry = Backend(fail="consumer"), Backend()
        with patch.object(batch.compat_cli, "Runtime", Runtime):
            fail = self.review(path, status=1, backend_factory=lambda: first)
            passed = self.review(path, "--resume", self.root / "receipt", out="retry", backend_factory=lambda: retry)
        self.assertEqual(first.called, ["producer", "consumer"])
        self.assertEqual(retry.called, ["consumer"])
        self.assertEqual(fail["diagnostic_result"], "fail")
        self.assertEqual(passed["diagnostic_result"], "pass")
        self.assertEqual(passed["freshness"], "current")
        self.assertEqual(passed["manifest_sha256"], digest(canonical(manifest)))
        self.assertEqual(passed["receipt"]["identity"]["sha"], self.head)
        self.assertTrue(all(member["standalone_tested"] is False for member in passed["members"]))
        self.assertNotIn("local-ci/required", json.dumps(passed))

    def test_outdated_member_or_target_stops_before_execution(self):
        _, path = self.saved()
        for key in ("feature/first", "main", "integration"):
            with self.subTest(branch=key):
                expected = self.branches[key]
                self.branches[key] = "f" * 40
                try:
                    self.assertIn("BATCH_REF_MOVED", self.review(path, status=2))
                finally:
                    self.branches[key] = expected
        self.assertFalse((self.root / "receipt").exists())

    def test_changed_observation_after_run_returns_historical_receipt(self):
        _, path = self.saved()
        backend = Backend()
        dispatch = batch.compat_cli.dispatch

        def move_member(*args):
            result = dispatch(*args)
            self.branches["feature/second"] = self.head
            self.pulls[12] = self.pull(12, "main", "feature/second")
            return result

        with patch.object(batch.compat_cli, "Runtime", Runtime), patch.object(
            batch.compat_cli, "dispatch", side_effect=move_member,
        ):
            result = self.review(path, status=2, backend_factory=lambda: backend)
        self.assertEqual(result["freshness"], "stale")
        self.assertEqual(result["diagnostic_result"], "pass")
        self.assertEqual(result["members"][1]["head_sha"], self.second)

    def test_stacked_member_is_replayed_only_from_its_declared_base(self):
        self.branches["feature/second"] = self.head
        self.pulls[12] = self.pull(12, "feature/first", "feature/second")
        self.assertIn("BATCH_HEAD_SHARED_WITH_MEMBER", self.plan(status=2))
        self.update_integration(self.commit("empty marker"))
        manifest = self.plan()
        self.assertEqual(manifest["marker"], self.branches["integration"])
        self.assertEqual(manifest["members"][1]["range_base"], self.first)
        self.assertEqual(len(manifest["members"][1]["commits"]), 1)
        self.assertIn("BATCH_UNDECLARED_BASE", self.plan(12, 11, status=2))

    def sync_second(self):
        self.git("switch", "-q", "feature/second")
        self.git("merge", "--no-ff", "-m", "sync first member", self.first)
        top = self.git("rev-parse", "HEAD")
        self.branches["feature/second"] = top
        self.pulls[12] = self.pull(12, "feature/first", "feature/second")
        self.git("switch", "-q", "integration")
        return top

    def test_exact_stack_preserves_the_original_merge_and_both_parents(self):
        top = self.sync_second()
        self.git("reset", "--hard", top)
        marker = self.commit("empty marker")
        self.update_integration(marker)
        manifest = self.plan()
        second = manifest["members"][1]["commits"]
        self.assertEqual([row["source"] for row in second], [self.second, top])
        self.assertEqual(second[-1]["parents"], [self.second, self.first])
        self.assertEqual(second[-1]["rebased"], top)
        self.assertEqual(manifest["marker"], marker)
        self.edit_line(3, "integration change")
        self.git("commit", "-qa", "--amend", "--no-edit")
        self.update_integration(self.git("rev-parse", "HEAD"))
        self.assertIn("BATCH_NONLINEAR_HISTORY", self.plan(status=2))

    def test_explicit_tail_squash_requires_exact_parent_and_tree(self):
        top = self.sync_second()
        tree = self.git("rev-parse", top + "^{tree}")
        candidate = self.git("commit-tree", tree, "-p", self.first, "-m", "squashed tail")
        self.update_integration(candidate)
        self.assertIn("BATCH_NONLINEAR_HISTORY", self.plan(status=2))
        manifest = self.plan(squash_last=True)
        self.assertTrue(manifest["squash_last"])
        self.assertIsNone(manifest["marker"])
        self.assertEqual(manifest["members"][-1]["squashed_to"], candidate)
        self.assertEqual([row["source"] for row in manifest["members"][-1]["commits"]], [self.second, top])
        path = self.root / "batch.json"
        path.write_text(json.dumps(manifest))
        path.chmod(0o600)
        self.assertEqual(self.cli("plan", "--batch-file", path), manifest)
        self.git("reset", "--hard", candidate)
        self.edit_line(3, "unauthorized edit")
        self.git("commit", "-qa", "--amend", "--no-edit")
        self.update_integration(self.git("rev-parse", "HEAD"))
        self.assertIn("BATCH_SQUASH_LAST_NOT_EXACT_STACK_DELTA", self.plan(status=2, squash_last=True))
        wrong_parent = self.git("commit-tree", tree, "-p", self.base, "-m", "squashed all members")
        self.update_integration(wrong_parent)
        self.assertIn("BATCH_SQUASH_LAST_NOT_EXACT_STACK_DELTA", self.plan(status=2, squash_last=True))

    def test_extra_or_substituted_integration_changes_are_refused(self):
        self.edit_line(3, "new integration change")
        self.update_integration(self.commit("extra change"))
        self.assertIn("BATCH_EXTRA_INTEGRATION_CHANGES", self.plan(status=2))
        self.git("reset", "--hard", self.head)
        self.edit_line(3, "unreviewed change")
        self.git("commit", "-qam", "substituted change", "--amend")
        self.update_integration(self.git("rev-parse", "HEAD"))
        self.assertIn("BATCH_REPLAY_TREE_MISMATCH", self.plan(status=2))

    def test_conflict_requires_review_instead_of_accepting_an_arbitrary_resolution(self):
        self.git("switch", "-q", "feature/second")
        self.edit_line(1, "conflicting edit")
        self.git("commit", "-qa", "--amend", "--no-edit")
        self.branches["feature/second"] = self.git("rev-parse", "HEAD")
        self.pulls[12] = self.pull(12, "main", "feature/second")
        self.assertIn("BATCH_REPLAY_CONFLICT", self.plan(status=2))

    def test_workflow_change_then_revert_is_still_refused_before_execution(self):
        self.git("switch", "-q", "feature/second")
        workflow = self.repo / "workflow.yml"
        workflow.write_bytes(WORKFLOW + b"# changed\n")
        self.commit("workflow change")
        workflow.write_bytes(WORKFLOW)
        self.branches["feature/second"] = self.commit("restore workflow")
        self.pulls[12] = self.pull(12, "main", "feature/second")
        self.git("switch", "-q", "integration")
        self.git("cherry-pick", f"{self.second}..{self.branches['feature/second']}")
        self.update_integration(self.git("rev-parse", "HEAD"))
        _, path = self.saved()
        self.assertIn("BATCH_WORKFLOW_HISTORY_CHANGED", self.review(path, status=2))

    def test_forks_and_substituted_manifest_are_refused(self):
        manifest, path = self.saved()
        manifest["members"][0]["commits"][0]["tree"] = "f" * 40
        path.write_text(json.dumps(manifest))
        self.assertIn("BATCH_MANIFEST_CHANGED", self.review(path, status=2))
        self.pulls[11]["head"]["repo"]["id"] = 999
        self.assertIn("BATCH_REPOSITORY_ID_CHANGED", self.plan(status=2))
