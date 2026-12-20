from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from localci.__main__ import main
from localci.scheduler import schedule
from test_sealed_compat import Runtime, WORKFLOW
from test_sealed_evidence import Backend


MANIFEST = """schema: 1
adapter: scripts/ci-local/fixture.json
resources:
  file: lirci.resources.yml
  profile: default
profiles:
  default:
    parallel: 2
  fast:
    parallel: 4
"""


class ProjectConfigTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "workflow.yml").write_bytes(WORKFLOW)
        self.adapter = "scripts/ci-local/fixture.json"
        (self.repo / self.adapter).parent.mkdir(parents=True)
        (self.repo / self.adapter).write_text(json.dumps({
            "schema": 1, "workflow": "workflow.yml", "tools": {}, "worker_image": "sha256:" + "a" * 64,
            "service_images": {}, "resource_label": "test-ci", "repository": "test/source",
            "guest_docker": False, "cache": "", "reuse": ["producer"],
        }))
        self.path = self.repo / "lirci.yml"
        self.path.write_text(MANIFEST)
        self.base = self.commit()
        self.path.write_text(MANIFEST.replace("fixture.json", "untrusted.json"))
        self.head = self.commit()
        self.path.write_text("invalid working tree")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid", "commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD")

    def call(self, *args, expected=0, backend=None, refusal=None):
        def backend_factory():
            self.assertIsNotNone(backend, "unexpected access to the VM")
            return backend

        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(args, backend_factory=backend_factory)
        self.assertEqual(code, expected, output.getvalue() + error.getvalue())
        if refusal:
            self.assertIn(refusal, error.getvalue())
        return json.loads(output.getvalue()) if output.getvalue() else None

    def compat(self, action, *args, manifest=True, launcher=None, **options):
        config = ("--manifest", "lirci.yml") if manifest else ("--adapter", self.adapter)
        return self.call("compat", action, "--repo", str(self.repo), "--head", self.head, "--base", self.base,
                         "--launcher", launcher or self.base, *config, *args, **options)

    def test_plan_and_resolution_use_only_launcher_manifest(self):
        explicit = self.compat("plan", manifest=False)
        self.assertEqual(self.compat("plan", "--profile", "fast"), explicit)
        self.assertEqual(self.compat("plan"), explicit)
        args = ("config", "show", "--resolved", "--repo", str(self.repo), "--launcher", self.base,
                "--manifest", "lirci.yml")
        default = self.call(*args)
        self.assertEqual(default["profile"], "default")
        self.assertEqual(default["manifest"]["launcher"], self.base)
        self.assertEqual(default["settings"]["adapter"], {"value": self.adapter, "source": "manifest"})
        self.assertEqual(default["settings"]["resources"]["value"]["file"], "lirci.resources.yml")
        self.assertEqual(self.call(*args, "--profile", "fast")["settings"]["parallel"],
                         {"value": 4, "source": "profile"})
        self.assertEqual(self.call(*args, "--profile", "fast", "--parallel", "1")["settings"]["parallel"],
                         {"value": 1, "source": "cli"})

    def test_select_jobs_preserves_transitive_needs_and_all_matrix_cases(self):
        (self.repo / "workflow.yml").write_bytes(WORKFLOW + b"""  checks:
    runs-on: ubuntu-latest
    needs: consumer
    strategy:
      matrix:
        part: ['one', 'two']
    steps:
      - run: echo ${{ matrix.part }}
""")
        self.head = self.commit()
        selected = self.compat("plan", "--job", "checks", launcher=self.head, manifest=False)
        self.assertEqual([job["id"] for job in selected["jobs"]],
                         ["producer", "consumer", "checks--01", "checks--02"])
        self.assertEqual([job["needs"] for job in selected["jobs"]],
                         [[], ["producer"], ["consumer"], ["consumer"]])
        self.assertEqual(selected["reuse"], ["producer"])
        self.assertEqual(selected, self.compat("plan", "--job", "producer", "--job", "checks",
                                               "--job", "checks", launcher=self.head, manifest=False))
        full = self.compat("plan", launcher=self.head, manifest=False)
        self.assertIn("optional", [job["id"] for job in full["jobs"]])
        self.assertNotEqual(selected["identity_without_runtime"]["plan_sha256"],
                            full["identity_without_runtime"]["plan_sha256"])
        self.compat("run", "--job", "checks--01", "--out", str(self.root / "unknown-job"), "--trusted-code",
                    launcher=self.head, manifest=False, expected=2, refusal="COMPAT_UNKNOWN_JOB")
        self.assertFalse((self.root / "unknown-job").exists())

    def test_run_resume_and_inspect_in_both_directions(self):
        with patch("localci.compat_cli.Runtime", Runtime), patch("localci.compat_cli.schedule", wraps=schedule) as run:
            for use_manifest in (False, True):
                with self.subTest(first_uses_manifest=use_manifest):
                    first = self.root / f"first-{use_manifest}"
                    second = self.root / f"second-{use_manifest}"
                    old = self.compat("run", "--out", str(first), "--trusted-code", "--parallel", "1",
                                      manifest=use_manifest, expected=1, backend=Backend(fail="consumer"))
                    self.assertEqual(run.call_args.args[6], 1)
                    self.compat("inspect", "--receipt", str(first), manifest=not use_manifest, expected=1)
                    backend = Backend()
                    profile = () if use_manifest else ("--profile", "fast")
                    resumed = self.compat("resume", "--receipt", str(first), "--out", str(second),
                                          "--trusted-code", *profile, manifest=not use_manifest, backend=backend)
                    self.assertEqual(run.call_args.args[6], 2 if use_manifest else 4)
                    rows = {row["job"]: row for row in resumed["receipt"]["results"]}
                    self.assertEqual(backend.called, ["consumer"])
                    self.assertEqual(rows["producer"]["reused_from"], old["receipt"]["attempt"])
                    self.assertIsNone(rows["consumer"]["reused_from"])
                    self.assertEqual(self.compat("inspect", "--receipt", str(second), manifest=use_manifest), resumed)

    def test_manifest_cannot_resume_with_a_different_effective_adapter(self):
        first = self.root / "first"
        with patch("localci.compat_cli.Runtime", Runtime):
            self.compat("run", "--out", str(first), "--trusted-code", manifest=False, backend=Backend())
            adapter = json.loads((self.repo / self.adapter).read_text())
            adapter["reuse"] = []
            (self.repo / self.adapter).write_text(json.dumps(adapter))
            self.path.write_text(MANIFEST)
            new_launcher = self.commit()
            follow = self.root / "follow"
            backend = Backend()
            self.compat("resume", "--out", str(follow), "--trusted-code", "--receipt", str(first),
                        launcher=new_launcher, backend=backend, expected=2, refusal="IDENTITY_MISMATCH")
            self.assertEqual(backend.called, [])
            self.assertFalse(follow.exists())

    def test_receipt_refuses_a_different_job_selection(self):
        first = self.root / "selected"
        follow = self.root / "follow"
        with patch("localci.compat_cli.Runtime", Runtime):
            run = self.compat("run", "--job", "consumer", "--out", str(first), "--trusted-code",
                              backend=Backend())
            inspected = self.compat("inspect", "--job", "producer", "--job", "consumer",
                                    "--receipt", str(first))
            self.assertEqual(inspected, run)
            self.compat("inspect", "--job", "producer", "--receipt", str(first),
                        expected=2, refusal="IDENTITY_MISMATCH")
            backend = Backend()
            self.compat("resume", "--job", "producer", "--receipt", str(first), "--out", str(follow),
                        "--trusted-code", backend=backend, expected=2, refusal="IDENTITY_MISMATCH")
            self.assertEqual(backend.called, [])
            self.assertFalse(follow.exists())

    def test_validate_rejects_bad_schema_duplicate_keys_and_invalid_values(self):
        self.path.write_text(MANIFEST)
        args = ("config", "validate", "--manifest", str(self.path))
        self.assertTrue(self.call(*args)["valid"])
        for invalid, reason in (
            ("schema: 2\n" + MANIFEST.split("\n", 1)[1], "MANIFEST_SCHEMA"),
            (MANIFEST + "trusted_code: true\n", "MANIFEST_KEYS"),
            (MANIFEST + "schema: 1\n", "duplicate or non-string YAML key"),
            (MANIFEST.replace("parallel: 4", "parallel: true"), "MANIFEST_PROFILE_PARALLEL"),
            (MANIFEST.replace("lirci.resources.yml", "../lirci.resources.yml"), "MANIFEST_RESOURCES"),
        ):
            with self.subTest(reason=reason):
                self.path.write_text(invalid)
                self.call(*args, expected=2, refusal=reason)

    def test_invalid_selection_and_manifest_fail_before_vm_start(self):
        run = ("--out", str(self.root / "run"), "--trusted-code")
        self.compat("run", *run, "--profile", "missing", expected=2, refusal="MANIFEST_UNKNOWN_PROFILE")
        self.compat("run", *run, "--profile", "fast", manifest=False, expected=2,
                    refusal="MANIFEST_REQUIRED_FOR_PROFILE")
        self.compat("run", *run, "--adapter", self.adapter, expected=2, refusal="MANIFEST_CONFLICT")
        self.compat("run", "--out", str(self.root / "run"), expected=2,
                    refusal="TRUSTED_CODE_CONFIRMATION_REQUIRED")
        self.path.unlink()
        os.symlink("workflow.yml", self.path)
        symlink = self.commit()
        self.compat("run", *run, launcher=symlink, expected=2, refusal="MANIFEST_LAUNCHER_FILE")
