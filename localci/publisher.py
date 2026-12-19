"""Deliver a durable local decision as an advisory GitHub check."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from time import time

from . import evidence
from .github import GitHub, app_token, matches_visibility
from .intent import transaction
from .model import HEX256, SHA1, Refused
from .policy import fields, matches, read_document, require
from .receipt import ATTEMPT, private_dir


CHECK_NAME = "LIRCI advisory (optional)"
LEGACY_CHECK_NAME = "LIRCI beta (optional)"


def add_arguments(parser):
    parser.add_argument("--config", type=Path, required=True, help="private advisory publisher configuration")
    parser.add_argument("--key", type=Path, required=True, help="private GitHub App PEM or provider API token")
    parser.add_argument("--state", type=Path, required=True, help="trusted controller state")
    parser.add_argument("--request", required=True, help="request ID from attest verify")


def read_config(path):
    config = read_document(path)
    reason = "PUBLISHER_CONFIG_INVALID"
    require(type(config) is dict, reason)
    config.setdefault("repository_visibility", "private")
    fields(config, "schema app_id installation_id repository repository_id target_branch policy_sha256 repository_visibility", reason)
    require(type(config["schema"]) is int and config["schema"] == 1
            and all(type(config[key]) is int and config[key] > 0
                    for key in ("app_id", "installation_id", "repository_id"))
            and matches(re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+"), config["repository"])
            and type(config["target_branch"]) is str and bool(config["target_branch"])
            and config["repository_visibility"] in ("private", "public")
            and matches(HEX256, config["policy_sha256"]), reason)
    return config


@contextmanager
def delivery_lock(state):
    with private_dir(state) as parent:
        fd = os.open("publisher.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                     mode=0o600, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and info.st_nlink == 1 and not info.st_mode & 0o077, "UNSAFE_PUBLISHER_LOCK")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Refused("PUBLISHER_BUSY") from error
            yield
        finally:
            os.close(fd)


def current_decision(db, request, config, now):
    row = db.execute("SELECT * FROM intents_v1 WHERE request_id = ?", (request,)).fetchone()
    require(row is not None and row["decision"] is not None, "PUBLISHER_DECISION_REQUIRED")
    require(row["issued_at"] <= now < row["expires_at"], "PUBLISHER_DECISION_EXPIRED")
    require(db.execute("SELECT 1 FROM intents_v1 WHERE target = ? AND seq > ? LIMIT 1",
                       (row["target"], row["seq"])).fetchone() is None, "PUBLISHER_DECISION_SUPERSEDED")
    decision = json.loads(row["decision"])
    context = json.loads(row["context"])
    candidate = decision["candidate"]
    require(decision["schema"] in (1, 2) and decision["request_id"] == request
            and decision["receipt_sha256"] == row["receipt_sha"]
            and candidate.get("provider", "github") == config.get("provider", "github")
            and candidate == context["candidate"] and candidate["repository_id"] == config["repository_id"]
            and candidate["target_branch"] == config["target_branch"]
            and decision["policy_sha256"] == context["policy_sha256"] == config["policy_sha256"]
            and decision["decision"] in {"eligible", "refused"}
            and bool(decision["failed_jobs"]) == (decision["decision"] == "refused")
            and all(matches(SHA1, candidate[key]) for key in ("head_sha", "base_sha")),
            "PUBLISHER_DECISION_MISMATCH")
    if decision["schema"] == 1:
        require(decision["provenance"] == {"mode": "fresh", "attempt": row["attempt"]},
                "PUBLISHER_DECISION_MISMATCH")
    else:
        contract = evidence.request_contract(db, request)
        require(contract["context"] == context and contract["identity"] == decision["execution_identity"],
                "PUBLISHER_DECISION_MISMATCH")
        verified = evidence.verified_decision_evidence(db, row["receipt_sha"], contract, now)
        failed = sorted(name for name, result in verified.rows.items() if result["status"] != "pass")
        require(verified.attempt == row["attempt"] and verified.provenance() == decision["provenance"]
                and failed == decision["failed_jobs"], "PUBLISHER_DECISION_MISMATCH")
    return decision


def verify_pull(github, candidate, visibility="private"):
    pull = github.pull(candidate["pull_request"])
    require(pull["state"] == "open" and pull["number"] == candidate["pull_request"]
            and pull["base"]["repo"]["id"] == pull["head"]["repo"]["id"] == candidate["repository_id"]
            and matches_visibility(pull["base"]["repo"], visibility)
            and pull["base"]["ref"] == candidate["target_branch"]
            and pull["head"]["sha"] == candidate["head_sha"],
            "GITHUB_CANDIDATE_CHANGED")
    # GitHub can retain an earlier pull.base.sha after the base branch advances.
    require(github.branch_sha(pull["base"]["ref"]) == candidate["base_sha"]
            and github.branch_sha(pull["head"]["ref"]) == candidate["head_sha"],
            "GITHUB_CANDIDATE_CHANGED")


def matching(check, config, request, head):
    return ((check.get("app") or {}).get("id") == config["app_id"] and check.get("external_id") == request
            and check.get("name") == CHECK_NAME and check.get("head_sha") == head)


def deliver(state, config, request, github, clock=lambda: int(time())):
    require(matches(ATTEMPT, request), "INVALID_REQUEST_ID")
    try:
        return _deliver(state, config, request, github, clock)
    except (sqlite3.Error, KeyError, TypeError, IndexError) as error:
        raise Refused("PUBLISHER_STATE_OR_RESPONSE_INVALID") from error


def _deliver(state, config, request, github, clock):
    identity = f'{config["installation_id"]}/{config["app_id"]}/{config["repository_id"]}'
    stream = f"{identity}/{CHECK_NAME}"
    visibility = config.get("repository_visibility", "private")
    with delivery_lock(state):
        with transaction(state) as db:
            decision = current_decision(db, request, config, clock())
            candidate = decision["candidate"]
            verify_pull(github, candidate, visibility)
            db.execute("""CREATE TABLE IF NOT EXISTS deliveries_v1 (
                stream TEXT NOT NULL, request_id TEXT NOT NULL, check_id INTEGER,
                PRIMARY KEY (stream, request_id)
            )""")
            pending = db.execute("SELECT check_id FROM deliveries_v1 WHERE stream = ? AND request_id = ?",
                                 (stream, request)).fetchone()
            if pending is None:
                legacy = db.execute("SELECT 1 FROM deliveries_v1 WHERE stream = ? AND request_id = ?",
                                    (f"{identity}/{LEGACY_CHECK_NAME}", request)).fetchone()
                require(legacy is None, "PUBLISHER_LEGACY_DELIVERY")
                # Persist creation intent before POST. Never blindly POST again.
                db.execute("INSERT INTO deliveries_v1 (stream, request_id) VALUES (?, ?)", (stream, request))
        head = candidate["head_sha"]
        with transaction(state) as db:
            current_decision(db, request, config, clock())
            verify_pull(github, candidate, visibility)
            current_decision(db, request, config, clock())
            if pending is None:
                check = github.create({"name": CHECK_NAME, "head_sha": head, "external_id": request,
                                       "status": "in_progress"})
            elif pending["check_id"] is None:
                found = [row for row in github.find(head, CHECK_NAME) if matching(row, config, request, head)]
                require(len(found) == 1, "GITHUB_CREATE_UNRESOLVED")
                check = found[0]
            else:
                check = github.get(pending["check_id"])
            require(matching(check, config, request, head) and type(check["id"]) is int
                    and check["id"] > 0, "GITHUB_CHECK_IDENTITY_MISMATCH")
            check_id = check["id"]
            db.execute("UPDATE deliveries_v1 SET check_id = ? WHERE stream = ? AND request_id = ?",
                       (check_id, stream, request))
        conclusion = "success" if decision["decision"] == "eligible" else "failure"
        with transaction(state) as db:
            current_decision(db, request, config, clock())
            verify_pull(github, candidate, visibility)
            current_decision(db, request, config, clock())
            if check["status"] != "completed":
                require(check["status"] == "in_progress" and check["conclusion"] is None, "GITHUB_CHECK_STATE")
                # A retry PATCHes the existing check only if GET shows it still in progress.
                summary = "Attested resume" if decision["provenance"]["mode"] == "resume" else "Fresh run"
                check = github.update(check_id, {"status": "completed", "conclusion": conclusion,
                                      "output": {"title": CHECK_NAME, "summary":
                                                 summary + ": " + decision["decision"] + " under the configured policy."}})
            require(matching(check, config, request, head) and check["id"] == check_id
                    and check["status"] == "completed" and check["conclusion"] == conclusion,
                    "GITHUB_CHECK_COMPLETION_UNCONFIRMED")
        return {"schema": 1, "request_id": request, "check_run_id": check_id,
                "head_sha": head, "base_sha": candidate["base_sha"], "conclusion": conclusion}


def dispatch(args):
    with private_dir(args.key.parent) as directory:
        info = os.stat(args.key.name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077, "UNSAFE_GITHUB_APP_KEY")
    document = read_document(args.config)
    if type(document) is dict and document.get("provider") in ("gitlab", "bitbucket"):
        from .external_checks import dispatch as external_dispatch
        return external_dispatch(args, document)
    config = read_config(args.config)
    token = app_token(config, args.key)
    return deliver(args.state, config, args.request, GitHub(config["repository"], token))
