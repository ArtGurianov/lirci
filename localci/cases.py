"""Receipt-backed handoff for compiled workflow cases."""
import os
import re

from . import attachments
from .compat import applies
from .model import Refused, canonical, digest
from .receipt import load_unique, private_dir, read_at, require, write_atomic
from .worker import CONTROL_LIMIT, OUTPUT_LIMIT

STATUSES = {"pass": "success", "fail": "failure", "infra": "failure",
            "blocked": "failure", "skipped": "skipped"}


def details_name(job):
    return job + ".case.json"


def job_details(data, jid, state):
    require(type(data) is dict and data.keys() == {"job", "status", "steps", "outputs", "artifacts"}, "CASE_SHAPE")
    require(data["job"] == jid and data["status"] == state, "CASE_RESULT_MISMATCH")
    require(type(data["steps"]) is list and len(data["steps"]) <= 128 and all(
        type(row) is dict and row.keys() == {"step", "status"} and type(row["step"]) is str
        and len(row["step"]) <= 512 and type(row["status"]) is str and row["status"] in {"pass", "fail", "skipped"} for row in data["steps"]
    ), "CASE_STEPS_INVALID")
    outputs = data["outputs"]
    require(type(outputs) is dict and len(outputs) <= 64 and len(canonical(outputs)) <= OUTPUT_LIMIT and all(
        re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,80}", key) and type(value) is str and "\0" not in value
        for key, value in outputs.items()
    ), "CASE_OUTPUTS_INVALID")
    artifacts = attachments.manifest(data["artifacts"])
    if state in {"blocked", "skipped", "infra"}:
        require(not data["steps"] and not outputs and not artifacts, "CASE_UNEXECUTED_DATA")
    elif state == "fail":
        require(any(item["status"] == "fail" for item in data["steps"]), "CASE_FAILURE_DATA")
    else:
        require(all(item["status"] != "fail" for item in data["steps"]), "CASE_SUCCESS_DATA")
    return data


def aggregate(group, cases):
    states = [STATUSES[row["status"]] for row in cases]
    if "failure" in states:
        outputs = cases[0]["outputs"] if len(cases) == 1 else {}
        return {"status": "failure", "outputs": outputs}
    outputs = [row["outputs"] for row in cases if row["status"] == "pass"]
    if not outputs:
        return {"status": "skipped", "outputs": {}}
    if any(row != outputs[0] for row in outputs[1:]):
        raise Refused("CASE_MATRIX_OUTPUT_AMBIGUOUS: " + group)
    return {"status": "success", "outputs": outputs[0]}


def dependency_inputs(node, details):
    return {group: aggregate(group, [details[item] for item in ids])
            for group, ids in node["needs_groups"].items()}


def disposition(node, source, details, rows):
    by_group = dependency_inputs(node, details)
    states = {name: data["status"] for name, data in by_group.items()}
    values = {"github.event_name": source["event"], "github.base_ref": source["base_ref"]}
    values.update({"matrix." + key: item for key, item in node["matrix"].items()})
    for name, data in by_group.items():
        values[f"needs.{name}.result"] = data["status"]
        values.update({f"needs.{name}.outputs.{key}": item for key, item in data["outputs"].items()})
    if any(rows[dep]["status"] == "infra" for dep in node["needs"]):
        return "blocked"
    if node["when"] is None and any(state != "success" for state in states.values()):
        return "blocked" if "failure" in states.values() else "skipped"
    if not applies(node["when"], values, states):
        return "skipped"
    return None


class Cases:
    def __init__(self, compiled, directory, *, backend=None, replay=None, reuse=()):
        self.compiled = compiled
        self.nodes = {row["id"]: row for row in compiled["jobs"]}
        self.directory = directory
        self.blobs = directory / "blobs"
        self.backend = backend
        self.replay = replay
        self.reusable = set(reuse)
        self.results = {}

    def inputs(self, jid):
        return dependency_inputs(self.nodes[jid], self.results)

    def disposition(self, jid, rows):
        return disposition(self.nodes[jid], self.compiled["source"], self.results, rows)

    def execute(self, job, attempt, needs):
        spec = {"source": self.compiled["source"], "node": self.nodes[job.id], "needs": needs}
        inputs = {dep: self.results[dep]["artifacts"] for dep in job.needs}
        return self.backend.run_case(spec, attempt, self.blobs, inputs)

    def can_reuse(self, job, rows):
        return job.id in self.reusable and all(rows[dep]["reused_from"] is not None for dep in job.needs)

    def restore(self, jid):
        result = self.replay.results[jid]
        self.blobs.mkdir(mode=0o700, exist_ok=True)
        for info in result["artifacts"].values():
            attachments.publish(self.replay.read_blob(info), self.blobs, info)
        return result

    def read_blob(self, info):
        return attachments.verified(self.blobs, info)

    def record(self, jid, state, details):
        if details is None:
            details = {"job": jid, "status": state, "steps": [], "outputs": {}, "artifacts": {}}
        self.results[jid] = job_details(details, jid, state)
        raw = canonical(details)
        write_atomic(self.directory, details_name(jid), raw)
        return digest(raw)

    def validate(self, fd, rows):
        filenames, files = set(), {}
        self.results.clear()
        for jid, node in self.nodes.items():
            if jid not in rows:
                continue
            row = rows[jid]
            require(set(node["needs"]) <= self.results.keys(), "CASE_DEPENDENCY_INCOMPLETE")
            name = details_name(jid)
            raw = read_at(fd, name, CONTROL_LIMIT)
            require(digest(raw) == row["details"], "CASE_DETAILS_CHANGED")
            disposition = self.disposition(jid, rows)
            if disposition:
                require(disposition == row["status"], "CASE_CONDITION_INCONSISTENT")
            else:
                require(row["status"] not in {"blocked", "skipped"}, "CASE_CONDITION_INCONSISTENT")
            details = job_details(load_unique(raw), jid, row["status"])
            if row["reused_from"] is not None:
                require(jid in self.reusable and all(rows[dep]["reused_from"] == row["reused_from"]
                                                     for dep in node["needs"]), "CASE_REUSE_UNAUTHORIZED")
            self.results[jid] = details
            filenames.add(name)
            for info in details["artifacts"].values():
                sha, size = info["sha256"], info["size"]
                if sha not in files:
                    self.read_blob(info)
                    files[sha] = size
                require(files[sha] == size, "ARTIFACT_METADATA_INVALID")
        if files or self.blobs.exists():
            with private_dir(self.blobs) as blob_directory:
                require(set(os.listdir(blob_directory)) == files.keys(), "CASE_UNEXPECTED_BLOB")
            filenames.add("blobs")
        return filenames
