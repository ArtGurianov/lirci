"""Host-generated receipts. Only fixed stdout/stderr streams cross the runtime boundary."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .model import HEX256, SHA1, Refused, canonical, digest

LOG_LIMIT = 4 * 1024 * 1024
RECEIPT_LIMIT = 256 * 1024
ATTEMPT = re.compile(r"[0-9a-f]{32}")
JOB = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,65}")
FIELDS = {"sha", "base", "workflow", "workflow_sha256", "source_sha256",
          "runner_sha256", "plan_sha256", "backend_sha256"}


def require(ok, message):
    if not ok:
        raise Refused("RECEIPT_" + message)


@contextmanager
def private_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "PRIVATE_DIRECTORY_REQUIRED")
        yield fd
    finally:
        os.close(fd)


def read_at(fd, name, limit):
    filefd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    try:
        info = os.fstat(filefd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == os.getuid() and not info.st_mode & 0o077, "UNSAFE_FILE")
        require(info.st_size <= limit, "SIZE_LIMIT")
        with os.fdopen(filefd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        require(len(data) <= limit and len(data) == info.st_size, "SIZE_LIMIT_OR_CHANGED_FILE")
        return data
    finally:
        os.close(filefd)


def write_atomic(root, name, data):
    # Sync the temporary file and destination directory around the atomic replacement.
    fd, path = tempfile.mkstemp(prefix=".localci-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(path, Path(root) / name)
        with private_dir(root) as directory:
            os.fsync(directory)
    finally:
        if os.path.exists(path):
            os.unlink(path)


def key_unique(rows):
    out = {}
    for key, value in rows:
        require(key not in out, "DUPLICATE_KEY")
        out[key] = value
    return out


def load_unique(data):
    def invalid(_):
        raise Refused("RECEIPT_NONSTANDARD_NUMBER")
    try:
        return json.loads(data, object_pairs_hook=key_unique, parse_constant=invalid)
    except (ValueError, RecursionError, UnicodeError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused("RECEIPT_INVALID_JSON") from error


def log_name(jid):
    require(type(jid) is str and JOB.fullmatch(jid), "BAD_JOB_NAME")
    return jid + ".log"


def store_log(directory, jid, data):
    require(type(data) is bytes and len(data) <= LOG_LIMIT, "LOG_LIMIT")
    write_atomic(directory, log_name(jid), data)
    return {"size": len(data), "sha256": digest(data)}


def checkpoint(directory, identity, attempt, results, complete):
    write_atomic(directory, "results.json", canonical(
        {"schema": 1, "identity": identity, "attempt": attempt, "complete": complete,
         "results": list(results.values())}) + b"\n")


def validate_identity(identity, expected=None):
    require(type(identity) is dict and identity.keys() == FIELDS, "IDENTITY_FIELDS")
    require(type(identity["workflow"]) is str and 0 < len(identity["workflow"]) <= 255,
            "IDENTITY_WORKFLOW")
    for key in ("sha", "base"):
        value = identity[key]
        require((key == "base" and value is None) or (type(value) is str and SHA1.fullmatch(value)),
                "IDENTITY_GIT")
    for key in FIELDS - {"sha", "base", "workflow"}:
        value = identity[key]
        require(type(value) is str and HEX256.fullmatch(value), "IDENTITY_FINGERPRINT")
    if expected is not None:
        require(all(identity.get(key) == value for key, value in expected.items()), "IDENTITY_MISMATCH")


def verify(directory, plan, identity=None, allow_partial=False, *, case_driver=None):
    """Validate metadata and load only expected, fixed-name bounded regular log files."""
    try:
        with private_dir(directory) as fd:
            data = load_unique(read_at(fd, "results.json", RECEIPT_LIMIT))
            require(type(data) is dict and data.keys() ==
                    {"schema", "identity", "attempt", "complete", "results"}, "SHAPE")
            require(type(data["schema"]) is int and data["schema"] == 1 and
                    type(data["complete"]) is bool and type(data["attempt"]) is str and
                    ATTEMPT.fullmatch(data["attempt"]) and type(data["results"]) is list,
                    "SCHEMA")
            validate_identity(data["identity"], identity)
            jobs = {job.id: job for job in plan.jobs}
            require(len(data["results"]) <= len(jobs), "RESULT_COUNT")
            rows, logs = {}, {}
            fields = {"job", "status", "code", "elapsed_ms", "log", "reused_from"}
            statuses = {"pass", "fail", "blocked", "infra"}
            idle = {"blocked"}
            if case_driver is not None:
                fields.add("details")
                statuses.add("skipped")
                idle.add("skipped")
            for row in data["results"]:
                require(type(row) is dict and row.keys() == fields, "ROW_SHAPE")
                jid, status = row["job"], row["status"]
                require(type(jid) is str and jid in jobs and jid not in rows, "UNKNOWN_OR_DUPLICATE_JOB")
                require(type(status) is str and status in statuses, "STATUS")
                limit = 22_000_000 if case_driver is not None else 4_000_000
                require(type(row["elapsed_ms"]) is int and 0 <= row["elapsed_ms"] <= limit,
                        "ELAPSED")
                reused = row["reused_from"]
                require(reused is None or (type(reused) is str and ATTEMPT.fullmatch(reused)
                        and status == "pass" and reused != data["attempt"]), "REUSE_ORIGIN")
                code = row["code"]
                require((status in idle and code is None and row["log"] is None
                         and row["elapsed_ms"] == 0) or (status not in idle and type(code) is int
                         and 0 <= code <= 255 and (code == 0) == (status == "pass")), "EXIT_CODE")
                if status not in idle:
                    meta = row["log"]
                    require(type(meta) is dict and meta.keys() == {"size", "sha256"}
                            and type(meta["size"]) is int and 0 <= meta["size"] <= LOG_LIMIT
                            and type(meta["sha256"]) is str and HEX256.fullmatch(meta["sha256"]),
                            "LOG_METADATA")
                    raw = read_at(fd, log_name(jid), LOG_LIMIT)
                    require(len(raw) == meta["size"] and digest(raw) == meta["sha256"], "LOG_CHANGED")
                    logs[jid] = raw
                rows[jid] = row
            extra = set()
            if case_driver is None:
                for jid, row in rows.items():
                    states = [rows.get(dep, {}).get("status") for dep in jobs[jid].needs]
                    require(None not in states and ((row["status"] == "blocked") ==
                            any(s != "pass" for s in states)), "DEPENDENCY_INCONSISTENT")
            else:
                extra = case_driver.validate(fd, rows)
            if data["complete"]:
                require(rows.keys() == jobs.keys(), "INCOMPLETE")
                require(set(os.listdir(fd)) == {"results.json"} | {log_name(jid) for jid in logs} | extra,
                        "UNEXPECTED_FILE")
            else:
                require(allow_partial, "INCOMPLETE")
            return data, rows, logs
    except OSError as error:
        raise Refused("RECEIPT_FILE_REFUSED: " + (error.strerror or "I/O")) from error



def export_verified(directory, checked, rows, logs):
    """Write a portable, verified receipt directory; never archive or overwrite."""
    directory.mkdir(mode=0o700)
    for jid, data in logs.items():
        store_log(directory, jid, data)
    checkpoint(directory, checked["identity"], checked["attempt"], rows, checked["complete"])
