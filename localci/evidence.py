"""Versioned attested job evidence in the controller's private SQLite ledger."""

from dataclasses import dataclass
from graphlib import TopologicalSorter

from . import attachments, cases
from .model import HEX256, canonical, digest
from .policy import fields, matches, require
from .receipt import LOG_LIMIT, RECEIPT_LIMIT, load_unique


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS evidence_v2 (
        request_id TEXT PRIMARY KEY, authorization BLOB NOT NULL, sha TEXT UNIQUE,
        receipt BLOB, sealed_at INTEGER
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS evidence_logs_v2 (
        sha TEXT PRIMARY KEY, data BLOB NOT NULL
    )""")


def contract_for(context, identity, generation, plan, policy, compiled=None):
    graph = {job.id: list(job.needs) for job in plan.jobs}
    rules = policy["resume"]
    contract = {"context": context, "identity": identity, "generation": generation,
                "jobs": [{"id": job, "needs": graph[job]} for job in TopologicalSorter(graph).static_order()],
                "rules": rules}
    if compiled is not None:
        fields = ("id", "needs", "needs_groups", "matrix", "when")
        contract["compat"] = {"source": compiled["source"], "required_jobs": policy["required_jobs"],
                              "cases": {node["id"]: {key: list(node[key]) if key == "when" and node[key] is not None else node[key]
                                                       for key in fields}
                                        for node in compiled["jobs"]}}
    return contract


def authorization(contract, intent, parent):
    return {"schema": 2, "request": intent["request_id"], "attempt": intent["attempt"],
            "issued_at": intent["issued_at"], "expires_at": intent["expires_at"],
            "contract": contract, "parent": parent}


@dataclass
class Verified:
    sha: str
    receipt: dict
    origins: dict

    @property
    def rows(self):
        return self.receipt["jobs"]

    @property
    def attempt(self):
        return self.receipt["authorization"]["attempt"]

    def provenance(self):
        return {"mode": "resume" if self.receipt["authorization"]["parent"] else "fresh",
                "attempt": self.attempt,
                "parent_receipt_sha256": self.receipt["authorization"]["parent"],
                "executed": sorted(job for job, row in self.rows.items() if row["origin"]["kind"] == "executed"),
                "reused": sorted(job for job, row in self.rows.items() if row["origin"]["kind"] == "reused")}


def reference(parent, job):
    return {"kind": "reused", "receipt": parent.sha, "attempt": parent.attempt,
            "job": job, "result": digest(canonical(parent.rows[job]))}


def fresh_enough(completed, now, max_age):
    return 0 <= now - completed < max_age


def read_log(db, sha, limit):
    row = db.execute("SELECT CASE WHEN length(data) <= ? THEN data END FROM evidence_logs_v2 WHERE sha = ?",
                     (limit, sha)).fetchone()
    require(row is not None and type(row[0]) is bytes and digest(row[0]) == sha, "EVIDENCE_LOG_UNAVAILABLE")
    return row[0]


def reusable(db, parent, contract, now):
    if parent is None:
        return None
    eligible = {}
    rules = contract["rules"]
    for node in contract["jobs"]:
        job = node["id"]
        if (job in rules["inputs"] and parent.rows[job]["status"] == "pass"
                and all(dep in eligible for dep in node["needs"])
                and fresh_enough(parent.origins[job][1], now, rules["max_job_age_seconds"])):
            eligible[job] = parent.rows[job]
    return ({"attempt": parent.attempt}, eligible,
            {job: read_log(db, row["log"]["sha256"], LOG_LIMIT) for job, row in eligible.items()})


def build_receipt(auth, rows, timestamps, parent, sealed_at, case_results=None):
    results = {}
    for job, row in rows.items():
        if row["reused_from"] is not None:
            require(parent is not None and row["reused_from"] == parent.attempt, "EVIDENCE_REUSE_SOURCE")
            origin = reference(parent, job)
        elif row["status"] in {"blocked", "skipped"}:
            origin = {"kind": row["status"]}
        else:
            origin = {"kind": "executed", "completed_at": timestamps[job]}
        results[job] = {"status": row["status"], "code": row["code"], "log": row["log"], "origin": origin,
                        "dependencies": {}}
        if case_results is not None:
            results[job]["case"] = case_results[job]
    origins = {}
    for node in auth["contract"]["jobs"]:
        job, deps = node["id"], node["needs"]
        row = results[job]
        row["dependencies"] = {dep: origins[dep] for dep in deps}
        origins[job] = (parent.origins[job][0] if row["origin"]["kind"] == "reused" else
                        digest(canonical([auth["attempt"], job, row])))
    return {"schema": 2, "authorization": auth, "sealed_at": sealed_at, "jobs": results}


def verify_blob(db, blob, limit, budget, seen):
    fields(blob, "sha256 size", "EVIDENCE_BLOB_METADATA")
    sha, size = blob["sha256"], blob["size"]
    require(matches(HEX256, sha) and type(size) is int and 0 <= size <= limit, "EVIDENCE_BLOB_METADATA")
    if sha not in seen:
        require(size <= budget, "EVIDENCE_BYTE_LIMIT")
        seen[sha] = len(read_log(db, sha, size))
        budget -= size
    require(seen[sha] == size, "EVIDENCE_BLOB_METADATA")
    return budget


def verify_jobs(db, receipt, parent, budget, seen_logs):
    auth = receipt["authorization"]
    contract = auth["contract"]
    compat = contract.get("compat")
    rows = receipt["jobs"]
    origins, details = {}, {}
    require(type(rows) is dict and rows.keys() == {node["id"] for node in contract["jobs"]},
            "EVIDENCE_JOB_SET")
    for node in contract["jobs"]:
        job, deps = node["id"], node["needs"]
        row = rows[job]
        fields(row, "status code log origin dependencies" + (" case" if compat else ""), "EVIDENCE_JOB_SHAPE")
        require(row["dependencies"] == {dep: origins[dep][0] for dep in deps}, "EVIDENCE_DEPENDENCIES")
        status, code, log, origin = (row[key] for key in ("status", "code", "log", "origin"))
        require(type(status) is str, "EVIDENCE_JOB_STATUS")
        result_sha = digest(canonical([auth["attempt"], job, row]))
        if compat:
            idle = cases.disposition(compat["cases"][job], compat["source"], details, rows)
            details[job] = cases.job_details(row["case"], job, status)
            for blob in details[job]["artifacts"].values():
                budget = verify_blob(db, blob, attachments.FILE_LIMIT, budget, seen_logs)
        else:
            idle = "blocked" if any(rows[dep]["status"] != "pass" for dep in deps) else None
        if idle:
            require(status == idle and code is None and log is None and origin == {"kind": idle},
                    "EVIDENCE_BLOCKED_JOB")
            origins[job] = (result_sha, None)
            continue
        require(status in ("pass", "fail") and type(code) is int and 0 <= code <= 255
                and (code == 0) == (status == "pass"), "EVIDENCE_JOB_STATUS")
        budget = verify_blob(db, log, LOG_LIMIT, budget, seen_logs)
        if type(origin) is dict and origin.get("kind") == "reused":
            require(parent is not None and status == "pass" and job in contract["rules"]["inputs"]
                    and parent.rows[job]["status"] == "pass" and origin == reference(parent, job)
                    and parent.rows[job]["log"] == log and parent.rows[job]["dependencies"] == row["dependencies"]
                    and parent.rows[job].get("case") == row.get("case"), "EVIDENCE_REUSE_PROVENANCE")
            origins[job] = parent.origins[job]
            require(fresh_enough(origins[job][1], auth["issued_at"], contract["rules"]["max_job_age_seconds"]),
                    "EVIDENCE_JOB_EXPIRED")
        else:
            fields(origin, "kind completed_at", "EVIDENCE_EXECUTION_PROVENANCE")
            completed = origin["completed_at"]
            require(origin["kind"] == "executed" and type(completed) is int
                    and auth["issued_at"] <= completed <= receipt["sealed_at"]
                    and all(origins[dep][1] is None or origins[dep][1] <= completed for dep in deps),
                    "EVIDENCE_EXECUTION_TIME")
            origins[job] = (result_sha, completed)
    return origins, budget


def read_chain(db, sha, contract, now, *, extra_depth=0):
    rules = contract["rules"]
    budget, chain, seen = rules["max_bytes"], [], set()
    sequence = float("inf")
    while sha is not None:
        require(matches(HEX256, sha) and sha not in seen, "EVIDENCE_CYCLE_OR_ADDRESS")
        require(len(chain) + extra_depth <= rules["max_depth"], "EVIDENCE_DEPTH_LIMIT")
        seen.add(sha)
        row = db.execute("""SELECT i.*, e.authorization, e.sealed_at,
            CASE WHEN length(e.receipt) <= ? THEN e.receipt END AS receipt
            FROM evidence_v2 e JOIN intents_v1 i USING (request_id) WHERE e.sha = ?""",
                         (min(RECEIPT_LIMIT, budget), sha)).fetchone()
        require(row is not None and row["receipt_sha"] == sha and type(row["receipt"]) is bytes,
                "EVIDENCE_SEAL_UNAVAILABLE_OR_SIZE_LIMIT")
        raw = row["receipt"]
        budget -= len(raw)
        require(digest(raw) == sha, "EVIDENCE_RECEIPT_DIGEST")
        receipt = load_unique(raw)
        fields(receipt, "schema authorization sealed_at jobs", "EVIDENCE_RECEIPT_SHAPE")
        auth = receipt["authorization"]
        fields(auth, "schema request attempt issued_at expires_at contract parent", "EVIDENCE_AUTHORIZATION")
        require(auth["contract"] == contract and row["context"] == canonical(contract["context"]),
                "EVIDENCE_IDENTITY_MISMATCH")
        require(type(receipt["schema"]) is int and receipt["schema"] == 2 and raw == canonical(receipt) and row["authorization"] == canonical(auth)
                and auth == authorization(contract, row, auth["parent"]), "EVIDENCE_AUTHORIZATION")
        require(type(receipt["sealed_at"]) is int and row["sealed_at"] == receipt["sealed_at"]
                and row["issued_at"] <= row["sealed_at"] <= now and row["sealed_at"] < row["expires_at"],
                "EVIDENCE_SEAL_TIME")
        require(row["seq"] < sequence and (not chain or row["sealed_at"] <= chain[-1][1]["authorization"]["issued_at"]),
                "EVIDENCE_PARENT_ORDER")
        sequence = row["seq"]
        chain.append((sha, receipt))
        sha = auth["parent"]
    parent = None
    seen_logs = {}
    for address, receipt in reversed(chain):
        origins, budget = verify_jobs(db, receipt, parent, budget, seen_logs)
        parent = Verified(address, receipt, origins)
    return parent


@dataclass
class CaseReplay:
    results: dict
    blobs: dict

    def read_blob(self, info):
        return self.blobs[info["sha256"]]


def case_replay(db, previous):
    if previous is None:
        return None
    results = {job: row["case"] for job, row in previous[1].items()}
    blobs = {}
    for details in results.values():
        for blob in details["artifacts"].values():
            if blob["sha256"] not in blobs:
                blobs[blob["sha256"]] = read_log(db, blob["sha256"], blob["size"])
    return CaseReplay(results, blobs)


def unsuccessful(result, contract):
    required = contract.get("compat", {}).get("required_jobs", result.rows.keys())
    return sorted(job for job, row in result.rows.items()
                  if row["status"] != "pass" and (row["status"] != "skipped" or job in required))


def seal(db, request, auth, rows, logs, timestamps, parent, now, driver=None):
    details = driver.results if driver is not None else None
    receipt = build_receipt(auth, rows, timestamps, parent, now, details)
    raw = canonical(receipt)
    require(len(raw) <= RECEIPT_LIMIT, "EVIDENCE_BYTE_LIMIT")
    sha = digest(raw)
    for content in logs.values():
        db.execute("INSERT OR IGNORE INTO evidence_logs_v2 (sha, data) VALUES (?, ?)", (digest(content), content))
    if details is not None:
        remaining, stored = auth["contract"]["rules"]["max_bytes"] - len(raw), set()
        for result in details.values():
            for blob in result["artifacts"].values():
                blob_sha = blob["sha256"]
                if blob_sha not in stored:
                    remaining -= blob["size"]
                    require(remaining >= 0, "EVIDENCE_BYTE_LIMIT")
                    db.execute("INSERT OR IGNORE INTO evidence_logs_v2 (sha, data) VALUES (?, ?)",
                               (blob_sha, driver.read_blob(blob)))
                    stored.add(blob_sha)
    db.execute("UPDATE evidence_v2 SET receipt = ?, sha = ?, sealed_at = ? WHERE request_id = ?",
               (raw, sha, now, request))
    db.execute("UPDATE intents_v1 SET receipt_sha = ? WHERE request_id = ?", (sha, request))
    return verified_decision_evidence(db, sha, auth["contract"], now)


def verified_decision_evidence(db, sha, contract, now):
    result = read_chain(db, sha, contract, now)
    require(result is not None, "EVIDENCE_SEAL_REQUIRED")
    require_current_results(result, contract, now)
    return result


def require_current_results(result, contract, now):
    require(all(row["status"] != "pass" or fresh_enough(result.origins[job][1], now,
                contract["rules"]["max_job_age_seconds"]) for job, row in result.rows.items()),
            "EVIDENCE_JOB_EXPIRED")


def request_contract(db, request):
    row = db.execute("SELECT authorization FROM evidence_v2 WHERE request_id = ? AND length(authorization) <= ?",
                     (request, RECEIPT_LIMIT)).fetchone()
    require(row is not None, "EVIDENCE_AUTHORIZATION_REQUIRED")
    auth = load_unique(row["authorization"])
    fields(auth, "schema request attempt issued_at expires_at contract parent", "EVIDENCE_AUTHORIZATION")
    return auth["contract"]
