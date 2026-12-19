from pathlib import Path
import tempfile
import unittest

from localci import attachments, compat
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
