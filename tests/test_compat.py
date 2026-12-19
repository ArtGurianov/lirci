import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from localci import attachments, compat, worker
from localci.cases import Cases, aggregate
from localci.model import Refused, canonical, digest

WORKFLOW = b"""
name: independent worker
on:
  pull_request:
jobs:
  classify:
    runs-on: ubuntu-latest
    outputs:
      scope: ${{ steps.diff.outputs.scope }}
    steps:
      - id: diff
        run: echo scope=full >> "$GITHUB_OUTPUT"
  checks:
    runs-on: ubuntu-latest
    needs: classify
    if: needs.classify.outputs.scope != 'draft'
    strategy:
      fail-fast: false
      matrix:
        slice: ['1/4', '2/4', '3/4', '4/4']
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: echo ${{ matrix.slice }}
  finalize:
    needs: checks
    runs-on: ubuntu-latest
    steps:
      - run: echo gate
"""


def plan(raw=WORKFLOW, tools=None):
    if tools is None:
        tools = {"node": ["20", "22"], "python": []}
    return compat.plan(raw, tools, head="a" * 40, base="b" * 40, event="pull_request", base_ref="main")


class CompatibilityTests(unittest.TestCase):
    def test_expanded_plan_is_stable_and_keeps_raw_matrix_values(self):
        compiled = plan()
        self.assertEqual(digest(canonical(compiled)), digest(canonical(plan())))
        cases = compiled["jobs"]
        self.assertEqual([case["id"] for case in cases],
                         ["classify", "checks--01", "checks--02", "checks--03", "checks--04", "finalize"])
        self.assertEqual(cases[-1]["needs"], [case["id"] for case in cases[1:-1]])
        self.assertEqual(cases[3]["matrix"], {"slice": "3/4"})

    def test_validation_detects_incompatible_runtime_before_execution(self):
        with self.assertRaisesRegex(Refused, "Node 20"):
            plan(tools={"node": ["22"]})
        for invalid in (
            WORKFLOW.replace(b"fail-fast: false", b"fail-fast: true"),
            WORKFLOW.replace(b"run: echo gate", b"run: echo ${{ secrets.PRIVATE }}"),
            WORKFLOW.replace(b"needs: checks", b"needs: finalize"),
            WORKFLOW.replace(b"uses: actions/setup-node@v4", b"uses: unknown/setup@v1"),
            WORKFLOW.replace(b"needs.classify.outputs.scope", b"needs.other.outputs.scope"),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(Refused):
                plan(invalid)

    def test_conditions_see_verified_outputs_and_terminal_states(self):
        compiled = plan()
        with tempfile.TemporaryDirectory() as directory:
            cases = Cases(compiled, Path(directory))
            cases.results["classify"] = {"status": "pass", "outputs": {"scope": "draft"}}
            self.assertEqual(cases.disposition("checks--02", {"classify": {"status": "pass"}}), "skipped")
            cases.results["classify"]["outputs"]["scope"] = "full"
            self.assertIsNone(cases.disposition("checks--02", {"classify": {"status": "pass"}}))
            self.assertEqual(cases.disposition("checks--02", {"classify": {"status": "infra"}}), "blocked")
        with self.assertRaisesRegex(Refused, "CASE_MATRIX_OUTPUT_AMBIGUOUS"):
            aggregate("checks", [{"status": "pass", "outputs": {"sha": "a"}},
                                 {"status": "pass", "outputs": {"sha": "b"}}])

    def test_blob_readback_rejects_changed_bytes_and_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            content = b"immutable artifact"
            info = {"size": len(content), "sha256": digest(content)}
            attachments.publish(content, root, info)
            self.assertEqual(attachments.verified(root, info), content)
            (root / info["sha256"]).write_bytes(b"corrupt")
            with self.assertRaisesRegex(Refused, "ARTIFACT_BLOB_CHANGED"):
                attachments.verified(root, info)
        for name in ("../escape", "/out/file", "part/../../secret", "part//name", "part/."):
            with self.assertRaisesRegex(Refused, "ARTIFACT_PATH_INVALID"):
                attachments.safe_name(name)


class CompatibilityWorkerTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.repo = self.root / "checkout"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "user.name=Worker Test",
                 "-c", "user.email=ci@example.invalid", "commit", "--allow-empty", "-qm", "Synthetic")
        self.sha = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def run_worker(self, raw, *, python=()):
        compiled = compat.plan(raw, {"node": [], "python": list(python)}, head=self.sha, base=self.sha,
                               event="pull_request", base_ref="main")
        case = {"node": compiled["jobs"][0], "source": compiled["source"], "needs": {}}
        out = self.root / "out"
        return worker.run(case, self.repo.resolve(), out, self.root / "tmp", environment=dict(os.environ))

    def test_setup_python_checks_the_baked_interpreter(self):
        bin_dir = self.root / "python-bin"
        bin_dir.mkdir()
        (bin_dir / "python").symlink_to(sys.executable)
        actual = f"{sys.version_info.major}.{sys.version_info.minor}"
        wrong = f"{sys.version_info.major}.{sys.version_info.minor + 1}"
        raw = b"""name: interpreter
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: '%s'
      - run: test "$(command -v python)" = '%s/python'
"""
        with patch.object(worker, "PYTHON_BIN", bin_dir):
            good = self.run_worker(raw % (actual.encode(), os.fsencode(bin_dir)), python=[actual])
            self.assertEqual([step["status"] for step in good["steps"]], ["pass", "pass"])
            (self.root / "out").rename(self.root / "first-out")
            (self.root / "tmp").rename(self.root / "first-tmp")
            bad = self.run_worker(raw % (wrong.encode(), os.fsencode(bin_dir)), python=[wrong])
        self.assertEqual([step["status"] for step in bad["steps"]], ["fail", "skipped"])
        self.assertIn(f"WORKER_PYTHON_VERSION_MISMATCH: expected {wrong}, found {actual}",
                      (self.root / "out" / "worker.log").read_text())

    def test_paths_take_precedence_in_reverse_write_order_across_steps(self):
        result = self.run_worker(b"""name: path order
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: |
          printf '%s\\n' /first /second >> "$GITHUB_PATH"
      - run: |
          test "${PATH%%:*}" = /second
          test ! -s "$GITHUB_PATH"
          printf '%s\\n' /third /first >> "$GITHUB_PATH"
      - run: |
          case "$PATH" in
            /first:/third:/second:*) ;;
            *) exit 88 ;;
          esac
""")
        self.assertEqual([step["status"] for step in result["steps"]], ["pass"] * 3)

    def test_failure_handlers_see_outputs_written_before_step_exit(self):
        result = self.run_worker(b"""name: step output after failure
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    outputs:
      outcome: ${{ steps.first.outputs.outcome }}
    steps:
      - id: first
        run: |
          printf 'outcome=partial\\n' >> "$GITHUB_OUTPUT"
          exit 42
      - if: failure() && steps.first.outputs.outcome == 'partial'
        env:
          OBSERVED: ${{ steps.first.outputs.outcome }}
        run: test "$OBSERVED" = partial
""")
        self.assertEqual([step["status"] for step in result["steps"]], ["fail", "pass"])
        self.assertEqual(result["outputs"], {"outcome": "partial"})
        self.assertEqual(aggregate("check", [result]),
                         {"status": "failure", "outputs": {"outcome": "partial"}})
