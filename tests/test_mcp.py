"""Unit and end-to-end stdio JSON-RPC tests for the LIRCI MCP server."""
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from localci.mcp_server import MCPServer
from test_sealed_compat import Runtime, WORKFLOW
from test_sealed_evidence import Backend


ADAPTER = {
    "schema": 1,
    "workflow": "workflow.yml",
    "tools": {},
    "worker_image": "sha256:" + "a" * 64,
    "service_images": {},
    "resource_label": "test-ci",
    "repository": "test/source",
    "guest_docker": False,
    "cache": "",
    "reuse": ["producer"],
}

MANIFEST = """schema: 1
adapter: scripts/ci-local/lirci.json
profiles:
  default:
    parallel: 2
  fast:
    parallel: 4
"""


class DoctorBackend(Backend):
    def verify(self):
        return {"backend_sha256": self.fingerprint, "amd64_binfmt": "rosetta", "host_loopback": False}


def git(repo, *args):
    cmd = ["git", "-C", str(repo)]
    if args and args[0] == "commit":
        cmd += ["-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid"]
    return subprocess.check_output(cmd + list(args), text=True).strip()


class MCPServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "scripts/ci-local").mkdir(parents=True)
        (self.repo / "workflow.yml").write_bytes(WORKFLOW)
        (self.repo / "scripts/ci-local/lirci.json").write_text(json.dumps(ADAPTER))
        (self.repo / "lirci.yml").write_text(MANIFEST)
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "initial")
        self.base = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "app.txt").write_text("v2\n")
        git(self.repo, "add", "app.txt")
        git(self.repo, "commit", "-q", "-m", "change")
        self.head = git(self.repo, "rev-parse", "HEAD")

    def exchange(self, server, messages):
        stdin = StringIO("\n".join(json.dumps(m) if isinstance(m, dict) else m for m in messages) + "\n")
        stdout = StringIO()
        self.assertEqual(server.serve(stdin=stdin, stdout=stdout), 0)
        return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]

    def test_protocol_handshake_tools_list_and_safety_boundaries(self):
        server = MCPServer(Backend, allow_execution=False, default_repo=self.repo)
        responses = self.exchange(server, [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "unknown/method"},
            "{not valid json",
        ])
        self.assertEqual(len(responses), 5)
        self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "lirci")
        self.assertEqual(responses[1]["result"], {})
        tool_names = {tool["name"] for tool in responses[2]["result"]["tools"]}
        self.assertIn("lirci_compat_plan", tool_names)
        self.assertIn("lirci_job_log", tool_names)
        self.assertIn("lirci_attest_preflight", tool_names)
        # Attestation mutation and status publishing must never be exposed to agents.
        for forbidden in ("lirci_attest_run", "lirci_attest_resume", "lirci_attest_verify", "lirci_publish_check"):
            self.assertNotIn(forbidden, tool_names)
        self.assertEqual(responses[3]["error"]["code"], -32601)
        self.assertEqual(responses[4]["error"]["code"], -32700)

    def test_read_only_mode_plans_and_refuses_execution(self):
        server = MCPServer(DoctorBackend, allow_execution=False, default_repo=self.repo)
        out_dir = self.root / "blocked-run"
        responses = self.exchange(server, [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "lirci_doctor", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "lirci_config_show",
                    "arguments": {"launcher": self.head, "manifest": "lirci.yml", "profile": "fast"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_plan",
                    "arguments": {
                        "head": self.head,
                        "base": self.base,
                        "launcher": self.head,
                        "manifest": "lirci.yml",
                        "jobs": ["consumer"],
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_run",
                    "arguments": {
                        "head": self.head,
                        "base": self.base,
                        "launcher": self.head,
                        "manifest": "lirci.yml",
                        "out": str(out_dir),
                        "trusted_code": True,
                    },
                },
            },
        ])
        self.assertFalse(responses[0]["result"]["isError"])
        self.assertEqual(responses[0]["result"]["structuredContent"]["backend_sha256"], "d" * 64)
        self.assertEqual(responses[1]["result"]["structuredContent"]["settings"]["parallel"]["value"], 4)
        plan = responses[2]["result"]["structuredContent"]
        self.assertEqual([j["id"] for j in plan["jobs"]], ["producer", "consumer"])
        self.assertTrue(responses[3]["result"]["isError"])
        self.assertIn("MCP_EXECUTION_DISABLED", responses[3]["result"]["structuredContent"]["error"])
        self.assertFalse(out_dir.exists())

    def test_agent_loop_run_inspect_log_and_resume_with_two_key_gate(self):
        server = MCPServer(Backend, allow_execution=True, default_repo=self.repo)
        first = self.root / "run-1"
        second = self.root / "run-2"
        common = {
            "head": self.head,
            "base": self.base,
            "launcher": self.head,
            "manifest": "lirci.yml",
            "jobs": ["consumer"],
        }

        class FailingConsumerRuntime(Runtime):
            fail_consumer = True

            def run_case(self, spec, attempt, blobs, inputs):
                if spec["node"]["id"] == "consumer" and self.fail_consumer:
                    return (
                        "fail",
                        42,
                        b"line 1: setup\nline 2: assertion failed on consumer\n",
                        15,
                        {
                            "job": "consumer",
                            "status": "fail",
                            "steps": [{"step": "run", "status": "fail"}],
                            "outputs": {},
                            "artifacts": {},
                        },
                    )
                return super().run_case(spec, attempt, blobs, inputs)

        with patch("localci.compat_cli.Runtime", FailingConsumerRuntime):
            # Missing trusted_code=true must still refuse even with --allow-execution.
            refused = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_run",
                    "arguments": {**common, "out": str(first), "trusted_code": False},
                },
            }])[0]["result"]
            self.assertTrue(refused["isError"])
            self.assertIn("TRUSTED_CODE_CONFIRMATION_REQUIRED", refused["structuredContent"]["error"])

            # 1. Run selective Review -> producer passes, consumer fails (exit 1).
            ran = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_run",
                    "arguments": {**common, "out": str(first), "trusted_code": True},
                },
            }])[0]["result"]
            self.assertFalse(ran["isError"])
            self.assertEqual(ran["structuredContent"]["exit_code"], 1)
            by_job = {j["job"]: j for j in ran["structuredContent"]["jobs"]}
            self.assertEqual(by_job["producer"]["status"], "pass")
            self.assertEqual(by_job["consumer"]["status"], "fail")
            self.assertEqual(by_job["consumer"]["failed_steps"], ["run"])

            # 2. Agent reads verified bounded log tail for the failed job.
            log_res = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "lirci_job_log",
                    "arguments": {**common, "receipt": str(first), "job_id": "consumer", "tail_lines": 1},
                },
            }])[0]["result"]
            self.assertFalse(log_res["isError"])
            log_data = log_res["structuredContent"]
            self.assertEqual(log_data["status"], "fail")
            self.assertTrue(log_data["truncated"])
            self.assertEqual(log_data["log_tail"], "line 2: assertion failed on consumer")

            # 3. Clear fault and resume -> producer reused, consumer reruns & passes.
            FailingConsumerRuntime.fail_consumer = False
            resumed = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_resume",
                    "arguments": {**common, "receipt": str(first), "out": str(second), "trusted_code": True},
                },
            }])[0]["result"]
            self.assertFalse(resumed["isError"])
            self.assertEqual(resumed["structuredContent"]["exit_code"], 0)
            resumed_jobs = {j["job"]: j for j in resumed["structuredContent"]["jobs"]}
            self.assertIsNotNone(resumed_jobs["producer"]["reused_from"])
            self.assertIsNone(resumed_jobs["consumer"]["reused_from"])
            self.assertEqual(resumed_jobs["consumer"]["status"], "pass")

            # 4. Inspect resumed receipt via MCP.
            inspected = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "lirci_compat_inspect",
                    "arguments": {**common, "receipt": str(second)},
                },
            }])[0]["result"]
            self.assertFalse(inspected["isError"])
            self.assertEqual(inspected["structuredContent"]["exit_code"], 0)

    def test_attest_preflight_works_in_read_only_mcp_mode(self):
        from localci.model import digest

        control = self.root / "control"
        control.mkdir(mode=0o700)
        state = self.root / "state"
        state.mkdir(mode=0o700)
        vm_home = self.root / "vm-home"
        vm_home.mkdir(mode=0o700)

        class PreflightBackend(DoctorBackend):
            home = vm_home

        server = MCPServer(PreflightBackend, allow_execution=False, default_repo=self.repo)
        plan_res = self.exchange(server, [{
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "lirci_compat_plan",
                "arguments": {
                    "head": self.head,
                    "base": self.base,
                    "launcher": self.head,
                    "adapter": "scripts/ci-local/lirci.json",
                },
            },
        }])[0]["result"]
        self.assertFalse(plan_res["isError"])
        ident = plan_res["structuredContent"]["identity_without_runtime"]
        wf_sha = digest((self.repo / "workflow.yml").read_bytes())
        policy_path = control / "policy.json"
        candidate_path = control / "candidate.json"
        policy_path.write_text(json.dumps({
            "schema": 2,
            "repository": {"provider": "github", "id": 123, "target_branch": "main"},
            "compat": {"launcher": self.head, "adapter": "scripts/ci-local/lirci.json"},
            "workflow": {"path": "workflow.yml", "sha256": wf_sha, "plan_sha256": ident["plan_sha256"]},
            "execution": {"runner_sha256": ident["runner_sha256"], "backend_sha256": "d" * 64},
            "required_jobs": ["producer", "consumer"],
            "protected_paths": {"workflow.yml": wf_sha},
            "max_age_seconds": 3600,
            "resume": {"max_depth": 3, "max_bytes": 16_000_000, "max_job_age_seconds": 3600, "inputs": {}},
        }))
        candidate_path.write_text(json.dumps({
            "schema": 1,
            "repository_id": 123,
            "target_branch": "main",
            "pull_request": 7,
            "head_sha": self.head,
            "base_sha": self.base,
            "observed_at": 1_800_000_000,
        }))
        policy_path.chmod(0o600)
        candidate_path.chmod(0o600)

        with patch("localci.attestation.time", return_value=1_800_000_010):
            res = self.exchange(server, [{
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "lirci_attest_preflight",
                    "arguments": {
                        "policy": str(policy_path),
                        "candidate": str(candidate_path),
                        "state": str(state),
                    },
                },
            }])[0]["result"]
        self.assertFalse(res["isError"])
        data = res["structuredContent"]
        self.assertTrue(data["advisory_only"])
        self.assertTrue(data["ready"])
        self.assertTrue(any("EMPTY_RESUME_INPUTS" in w for w in data["warnings"]))
        self.assertFalse((state / "intents.sqlite3").exists())

    def test_security_allowlists_path_traversal_symlink_redaction_and_framing(self):
        allowed_root = self.root / "allowed"
        allowed_root.mkdir(mode=0o700)
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        other_repo = self.root / "other-repo"
        other_repo.mkdir()
        escaped_link = allowed_root / "escape"
        escaped_link.symlink_to(outside)

        server = MCPServer(
            DoctorBackend,
            allow_execution=True,
            default_repo=self.repo,
            allowed_repos=(self.repo,),
            allowed_roots=(allowed_root,),
        )
        base_args = {"head": self.head, "base": self.base, "launcher": self.head, "manifest": "lirci.yml"}

        # 1. Repo outside allowlist refused.
        r1 = self.exchange(server, [{
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "lirci_compat_plan", "arguments": {**base_args, "repo": str(other_repo)}},
        }])[0]["result"]
        self.assertTrue(r1["isError"])
        self.assertIn("MCP_REPO_NOT_ALLOWED", r1["structuredContent"]["error"])

        # 2. Path traversal, relative path, outside root, symlink escape, and bad job_id all refused.
        bad_calls = [
            ("lirci_compat_inspect", {**base_args, "receipt": str(allowed_root / ".." / "outside")}, "MCP_PATH_TRAVERSAL_REFUSED"),
            ("lirci_compat_inspect", {**base_args, "receipt": "relative/receipt"}, "MCP_ABSOLUTE_PATH_REQUIRED"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(outside)}, "MCP_PATH_OUTSIDE_ALLOWED_ROOT"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(escaped_link)}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_run", {**base_args, "out": str(escaped_link / "newrun"), "trusted_code": True}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_run", {**base_args, "out": str(outside / "newrun"), "trusted_code": True}, "MCP_PATH_OUTSIDE_ALLOWED_ROOT"),
            ("lirci_job_log", {**base_args, "receipt": str(allowed_root), "job_id": "../secret"}, "MCP_INVALID_ARGUMENT"),
        ]
        for idx, (tool_name, tool_args, expected_err) in enumerate(bad_calls, start=10):
            res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }])[0]["result"]
            self.assertTrue(res["isError"], f"{tool_name} {tool_args} should have failed")
            self.assertIn(expected_err, res["structuredContent"]["error"])

        # 3. Secret redaction in lirci_job_log and no env leak.
        secret_token = "ghp_1234567890ABCDEFGHIJKLMNOPQRSTUV"
        bearer_token = "Bearer supersecrettokenvalue123456"

        class SecretLogRuntime(Runtime):
            def run_case(self, spec, attempt, blobs, inputs):
                if spec["node"]["id"] == "consumer":
                    return (
                        "fail", 1,
                        f"leaked {secret_token}\nauth: {bearer_token}\nnormal failure line\n".encode(),
                        10,
                        {"job": "consumer", "status": "fail", "steps": [{"step": "run", "status": "fail"}],
                         "outputs": {}, "artifacts": {}},
                    )
                return super().run_case(spec, attempt, blobs, inputs)

        run_dir = allowed_root / "run-secret"
        with patch("localci.compat_cli.Runtime", SecretLogRuntime), patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_ENVSECRET99999999999999999999"}):
            ran = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "lirci_compat_run", "arguments": {**base_args, "out": str(run_dir), "trusted_code": True}},
            }])[0]["result"]
            self.assertFalse(ran["isError"])
            self.assertNotIn("ENVSECRET", json.dumps(ran))

            log_res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 31, "method": "tools/call",
                "params": {"name": "lirci_job_log", "arguments": {**base_args, "receipt": str(run_dir), "job_id": "consumer"}},
            }])[0]["result"]
            self.assertFalse(log_res["isError"])
            self.assertTrue(log_res["structuredContent"]["redacted"])
            self.assertNotIn(secret_token, log_res["structuredContent"]["log_tail"])
            self.assertNotIn(bearer_token, log_res["structuredContent"]["log_tail"])
            self.assertIn("[REDACTED]", log_res["structuredContent"]["log_tail"])
            self.assertIn("normal failure line", log_res["structuredContent"]["log_tail"])

        # 4. Oversized request rejected cleanly (-32600) and stream recovers for next call.
        huge = '{"jsonrpc":"2.0","id":40,"method":"ping","params":{"pad":"' + ("x" * 1_100_000) + '"}}\n'
        follow = '{"jsonrpc":"2.0","id":41,"method":"ping"}\n{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":40}}\n'
        out = StringIO()
        server.serve(stdin=StringIO(huge + follow), stdout=out)
        lines = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["error"]["code"], -32600)
        self.assertEqual(lines[1], {"jsonrpc": "2.0", "id": 41, "result": {}})

        # 5. Content-Length framing support.
        body = json.dumps({"jsonrpc": "2.0", "id": 50, "method": "ping"})
        framed_in = f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n{body}"
        framed_out = StringIO()
        server.serve(stdin=StringIO(framed_in), stdout=framed_out)
        self.assertTrue(framed_out.getvalue().startswith("Content-Length: "))
        self.assertIn('"id":50', framed_out.getvalue())

    def test_subprocess_execution_timeout_kills_process_group(self):
        import sys
        from localci.mcp_server import _terminate_process_group
        with subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            self.assertIsNone(proc.poll())
            _terminate_process_group(proc, grace_seconds=1.0)
            self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
