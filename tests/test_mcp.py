"""Unit and end-to-end stdio JSON-RPC tests for the LIRCI MCP server."""
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from localci.mcp_server import MCPServer, _terminate_process_group
from localci.model import Refused, digest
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


def tool_data(result: dict) -> dict:
    return json.loads(result["content"][0]["text"])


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
        server = MCPServer(DoctorBackend, allow_execution=False, default_repo=self.repo)
        responses = self.exchange(server, [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "tools/list"},  # notification without id -> must return no reply
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lirci_doctor", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "unknown/method"},
            "{not valid json",
        ])
        self.assertEqual(len(responses), 6)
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
        # Under 2025-03-26, structuredContent must NOT be emitted.
        self.assertNotIn("structuredContent", responses[3]["result"])
        self.assertEqual(responses[4]["error"]["code"], -32601)
        self.assertEqual(responses[5]["error"]["code"], -32700)

        # Under 2025-06-18, structuredContent is emitted on success, omitted on isError.
        r_new = self.exchange(server, [
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "lirci_doctor", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "unknown_tool", "arguments": {}}},
        ])
        self.assertEqual(r_new[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("structuredContent", r_new[1]["result"])
        self.assertTrue(r_new[2]["result"]["isError"])
        self.assertNotIn("structuredContent", r_new[2]["result"])

    def test_fail_closed_allowlists_at_startup_and_runtime(self):
        # --allow-execution without allowlists must refuse at startup!
        with self.assertRaises(Refused) as err:
            MCPServer(DoctorBackend, allow_execution=True)
        self.assertIn("MCP_ALLOWLIST_REQUIRED", str(err.exception))

        with self.assertRaises(Refused) as err2:
            MCPServer(DoctorBackend, allow_execution=True, default_repo=self.repo)
        self.assertIn("MCP_ALLOWLIST_REQUIRED", str(err2.exception))

        # Read-only server without allowlists refuses repo- and path-taking tools fail-closed.
        bare = MCPServer(DoctorBackend, allow_execution=False)
        res = self.exchange(bare, [
            {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "lirci_compat_plan", "arguments": {
                    "repo": str(self.repo), "head": self.head, "base": self.base,
                    "launcher": self.head, "manifest": "lirci.yml",
                }},
            },
            {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "lirci_compat_inspect", "arguments": {
                    "repo": str(self.repo), "head": self.head, "base": self.base,
                    "launcher": self.head, "manifest": "lirci.yml", "receipt": str(self.root),
                }},
            },
        ])
        self.assertTrue(res[0]["result"]["isError"])
        self.assertIn("MCP_ALLOWED_REPO_REQUIRED", tool_data(res[0]["result"])["error"])
        self.assertTrue(res[1]["result"]["isError"])
        self.assertIn("MCP_ALLOWED_ROOT_REQUIRED", tool_data(res[1]["result"])["error"])

    def test_read_only_mode_plans_and_refuses_execution(self):
        server = MCPServer(
            DoctorBackend, allow_execution=False, default_repo=self.repo, allowed_roots=(self.root,)
        )
        out_dir = self.root / "blocked-run"
        responses = self.exchange(server, [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lirci_doctor", "arguments": {}}},
            {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "lirci_config_show", "arguments": {"launcher": self.head, "manifest": "lirci.yml", "profile": "fast"}},
            },
            {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "lirci_compat_plan",
                    "arguments": {"head": self.head, "base": self.base, "launcher": self.head, "manifest": "lirci.yml", "jobs": ["consumer"]},
                },
            },
            {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "lirci_compat_run",
                    "arguments": {"head": self.head, "base": self.base, "launcher": self.head, "manifest": "lirci.yml", "out": str(out_dir), "trusted_code": True},
                },
            },
        ])
        self.assertFalse(responses[0]["result"]["isError"])
        self.assertEqual(tool_data(responses[0]["result"])["backend_sha256"], "d" * 64)
        self.assertEqual(tool_data(responses[1]["result"])["settings"]["parallel"]["value"], 4)
        plan = tool_data(responses[2]["result"])
        self.assertEqual([j["id"] for j in plan["jobs"]], ["producer", "consumer"])
        self.assertTrue(responses[3]["result"]["isError"])
        self.assertIn("MCP_EXECUTION_DISABLED", tool_data(responses[3]["result"])["error"])
        self.assertFalse(out_dir.exists())

    def test_agent_loop_run_inspect_log_and_resume_with_two_key_gate(self):
        server = MCPServer(Backend, allow_execution=True, default_repo=self.repo, allowed_roots=(self.root,))
        first = self.root / "run-1"
        second = self.root / "run-2"
        common = {"head": self.head, "base": self.base, "launcher": self.head, "manifest": "lirci.yml", "jobs": ["consumer"]}

        class FailingConsumerRuntime(Runtime):
            fail_consumer = True

            def run_case(self, spec, attempt, blobs, inputs):
                if spec["node"]["id"] == "consumer" and self.fail_consumer:
                    return (
                        "fail", 42,
                        b"line 1: setup\nline 2: assertion failed on consumer\n", 15,
                        {"job": "consumer", "status": "fail", "steps": [{"step": "run", "status": "fail"}], "outputs": {}, "artifacts": {}},
                    )
                return super().run_case(spec, attempt, blobs, inputs)

        with patch("localci.compat_cli.Runtime", FailingConsumerRuntime):
            refused = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "lirci_compat_run", "arguments": {**common, "out": str(first), "trusted_code": False}},
            }])[0]["result"]
            self.assertTrue(refused["isError"])
            self.assertIn("TRUSTED_CODE_CONFIRMATION_REQUIRED", tool_data(refused)["error"])
            self.assertFalse(first.exists())

            ran = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "lirci_compat_run", "arguments": {**common, "out": str(first), "trusted_code": True}},
            }])[0]["result"]
            self.assertFalse(ran["isError"])
            ran_data = tool_data(ran)
            self.assertEqual(ran_data["exit_code"], 1)
            by_job = {j["job"]: j for j in ran_data["jobs"]}
            self.assertEqual(by_job["producer"]["status"], "pass")
            self.assertEqual(by_job["consumer"]["status"], "fail")
            self.assertEqual(by_job["consumer"]["failed_steps"], ["run"])

            log_res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "lirci_job_log", "arguments": {**common, "receipt": str(first), "job_id": "consumer", "tail_lines": 1}},
            }])[0]["result"]
            self.assertFalse(log_res["isError"])
            log_data = tool_data(log_res)
            self.assertEqual(log_data["status"], "fail")
            self.assertTrue(log_data["truncated"])
            self.assertEqual(log_data["log_tail"], "line 2: assertion failed on consumer")

            FailingConsumerRuntime.fail_consumer = False
            resumed = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "lirci_compat_resume", "arguments": {**common, "receipt": str(first), "out": str(second), "trusted_code": True}},
            }])[0]["result"]
            self.assertFalse(resumed["isError"])
            resumed_data = tool_data(resumed)
            self.assertEqual(resumed_data["exit_code"], 0)
            resumed_jobs = {j["job"]: j for j in resumed_data["jobs"]}
            self.assertIsNotNone(resumed_jobs["producer"]["reused_from"])
            self.assertIsNone(resumed_jobs["consumer"]["reused_from"])
            self.assertEqual(resumed_jobs["consumer"]["status"], "pass")

            inspected = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "lirci_compat_inspect", "arguments": {**common, "receipt": str(second)}},
            }])[0]["result"]
            self.assertFalse(inspected["isError"])
            self.assertEqual(tool_data(inspected)["exit_code"], 0)

    def test_attest_preflight_works_in_read_only_mcp_mode(self):
        control = self.root / "control"
        control.mkdir(mode=0o700)
        state = self.root / "state"
        state.mkdir(mode=0o700)
        vm_home = self.root / "vm-home"
        vm_home.mkdir(mode=0o700)

        class PreflightBackend(DoctorBackend):
            home = vm_home

        server = MCPServer(PreflightBackend, allow_execution=False, default_repo=self.repo, allowed_roots=(self.root,))
        plan_res = self.exchange(server, [{
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "lirci_compat_plan",
                "arguments": {"head": self.head, "base": self.base, "launcher": self.head, "adapter": "scripts/ci-local/lirci.json"},
            },
        }])[0]["result"]
        self.assertFalse(plan_res["isError"])
        ident = tool_data(plan_res)["identity_without_runtime"]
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
            "schema": 1, "repository_id": 123, "target_branch": "main", "pull_request": 7,
            "head_sha": self.head, "base_sha": self.base, "observed_at": 1_800_000_000,
        }))
        policy_path.chmod(0o600)
        candidate_path.chmod(0o600)

        with patch("localci.attestation.time", return_value=1_800_000_010):
            res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "lirci_attest_preflight", "arguments": {"policy": str(policy_path), "candidate": str(candidate_path), "state": str(state)}},
            }])[0]["result"]
        self.assertFalse(res["isError"])
        data = tool_data(res)
        self.assertTrue(data["advisory_only"])
        self.assertTrue(data["ready"])
        self.assertTrue(any("EMPTY_RESUME_INPUTS" in w for w in data["warnings"]))
        self.assertFalse((state / "intents.sqlite3").exists())

    def test_security_symlink_depth_bypass_lima_home_redaction_and_utf8_framing(self):
        allowed_root = self.root / "allowed"
        allowed_root.mkdir(mode=0o700)
        lima_inside = allowed_root / "lima"
        lima_inside.mkdir(mode=0o700)
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        other_repo = self.root / "other-repo"
        other_repo.mkdir()

        # Symlink attacks including depth-changing internal symlink and external symlink pointing into root!
        escaped_link = allowed_root / "escape"
        escaped_link.symlink_to(outside)
        nested = allowed_root / "a" / "b"
        nested.mkdir(parents=True)
        shallow_loop = nested / "link"
        shallow_loop.symlink_to(allowed_root)
        outside_into_root = self.root / "evil_link"
        outside_into_root.symlink_to(allowed_root)
        (allowed_root / "target").mkdir()

        server = MCPServer(
            DoctorBackend,
            allow_execution=True,
            default_repo=self.repo,
            allowed_repos=(self.repo,),
            allowed_roots=(allowed_root,),
            lima_home=lima_inside,
        )
        base_args = {"head": self.head, "base": self.base, "launcher": self.head, "manifest": "lirci.yml"}

        bad_calls = [
            ("lirci_compat_plan", {**base_args, "repo": str(other_repo)}, "MCP_REPO_NOT_ALLOWED"),
            ("lirci_compat_plan", {**base_args, "repo": "relative/repo"}, "MCP_ABSOLUTE_PATH_REQUIRED"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(allowed_root / ".." / "outside")}, "MCP_PATH_TRAVERSAL_REFUSED"),
            ("lirci_compat_inspect", {**base_args, "receipt": "relative/receipt"}, "MCP_ABSOLUTE_PATH_REQUIRED"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(outside)}, "MCP_PATH_OUTSIDE_ALLOWED_ROOT"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(escaped_link)}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(shallow_loop / "target")}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_inspect", {**base_args, "receipt": str(outside_into_root / "target")}, "MCP_PATH_OUTSIDE_ALLOWED_ROOT"),
            ("lirci_compat_run", {**base_args, "out": str(escaped_link / "newrun"), "trusted_code": True}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_run", {**base_args, "out": str(shallow_loop / "newrun"), "trusted_code": True}, "MCP_SYMLINK_REFUSED"),
            ("lirci_compat_run", {**base_args, "out": str(outside / "newrun"), "trusted_code": True}, "MCP_PATH_OUTSIDE_ALLOWED_ROOT"),
            ("lirci_compat_run", {**base_args, "out": str(lima_inside / "newrun"), "trusted_code": True}, "MCP_PATH_INSIDE_LIMA_HOME"),
            ("lirci_job_log", {**base_args, "receipt": str(allowed_root), "job_id": "../secret"}, "MCP_INVALID_ARGUMENT"),
        ]
        for idx, (tool_name, tool_args, expected_err) in enumerate(bad_calls, start=1):
            res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }])[0]["result"]
            self.assertTrue(res["isError"], f"{tool_name} {tool_args} should have failed")
            self.assertIn(expected_err, tool_data(res)["error"])

        # Secret redaction across log_tail (including PEM split across tail lines), outputs, AND error strings!
        secret_token = "ghp_1234567890ABCDEFGHIJKLMNOPQRSTUV"
        bearer_token = "Bearer supersecrettokenvalue123456"
        pem_block = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n-----END PRIVATE KEY-----\n"

        class SecretLogRuntime(Runtime):
            def run_case(self, spec, attempt, blobs, inputs):
                if spec["node"]["id"] == "consumer":
                    return (
                        "fail", 1,
                        (pem_block + f"leaked {secret_token}\nauth: {bearer_token}\nnormal failure line\n").encode(),
                        10,
                        {"job": "consumer", "status": "fail", "steps": [{"step": "run", "status": "fail"}],
                         "outputs": {"leak": secret_token}, "artifacts": {}},
                    )
                return super().run_case(spec, attempt, blobs, inputs)

        run_dir = allowed_root / "run-secret"
        with patch("localci.compat_cli.Runtime", SecretLogRuntime):
            ran = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "lirci_compat_run", "arguments": {**base_args, "out": str(run_dir), "trusted_code": True}},
            }])[0]["result"]
            self.assertFalse(ran["isError"])
            self.assertNotIn(secret_token, ran["content"][0]["text"])

            # tail_lines=4 slices right across the PEM block -> must still be redacted!
            log_res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 31, "method": "tools/call",
                "params": {"name": "lirci_job_log", "arguments": {**base_args, "receipt": str(run_dir), "job_id": "consumer", "tail_lines": 4}},
            }])[0]["result"]
            self.assertFalse(log_res["isError"])
            ld = tool_data(log_res)
            self.assertTrue(ld["redacted"])
            self.assertNotIn("MIIEvgIBADAN", ld["log_tail"])
            self.assertNotIn(secret_token, ld["log_tail"])
            self.assertNotIn(bearer_token, ld["log_tail"])
            self.assertIn("[REDACTED]", ld["log_tail"])
            self.assertIn("normal failure line", ld["log_tail"])

        # Error strings containing secrets must also be redacted.
        with patch.object(DoctorBackend, "verify", side_effect=Refused(f"boom {secret_token}")):
            err_res = self.exchange(server, [{
                "jsonrpc": "2.0", "id": 32, "method": "tools/call",
                "params": {"name": "lirci_doctor", "arguments": {}},
            }])[0]["result"]
            self.assertTrue(err_res["isError"])
            self.assertNotIn(secret_token, err_res["content"][0]["text"])
            self.assertIn("[REDACTED]", err_res["content"][0]["text"])

        # Binary Content-Length framing with multi-byte UTF-8, leading Content-Type header, and oversized drain!
        msg1 = json.dumps({"jsonrpc": "2.0", "id": 50, "method": "ping", "params": {"note": "привет 🚀"}}, ensure_ascii=False).encode("utf-8")
        oversized_body = b"x" * 1_100_000
        msg2 = json.dumps({"jsonrpc": "2.0", "id": 51, "method": "ping"}).encode("utf-8")
        stream_in = BytesIO(
            f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {len(msg1)}\r\n\r\n".encode("ascii") + msg1
            + f"Content-Length: {len(oversized_body)}\r\n\r\n".encode("ascii") + oversized_body
            + f"Content-Length: {len(msg2)}\r\n\r\n".encode("ascii") + msg2
        )
        stream_out = BytesIO()
        self.assertEqual(server.serve(stdin=stream_in, stdout=stream_out), 0)
        raw_out = stream_out.getvalue()
        self.assertIn(b'"id":50', raw_out)
        self.assertIn(b'"code":-32600', raw_out)
        self.assertIn(b'"id":51', raw_out)

    def test_subprocess_execution_timeout_kills_process_group(self):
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
