"""Local, single-controller RunIntent ledger."""

from contextlib import contextmanager
import json
import os
import sqlite3
import stat
from uuid import uuid4

from .model import canonical
from .policy import require
from .receipt import private_dir


@contextmanager
def transaction(root, *, initialize=False):
    with private_dir(root) as directory:
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        if initialize:
            flags |= os.O_CREAT
        fd = os.open("intents.sqlite3", flags, 0o600, dir_fd=directory)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and info.st_nlink == 1 and not info.st_mode & 0o077, "UNSAFE_INTENT_LEDGER")
        finally:
            os.close(fd)
        connection = sqlite3.connect(root / "intents.sqlite3", isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA fullfsync=ON")
            connection.execute("BEGIN IMMEDIATE")
            if initialize:
                connection.execute("""CREATE TABLE IF NOT EXISTS intents_v1 (
                    seq INTEGER PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, target TEXT NOT NULL,
                    context BLOB NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    attempt TEXT UNIQUE NOT NULL, receipt_sha TEXT, decision BLOB
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS intent_targets ON intents_v1(target, seq)")
            yield connection
            connection.commit()
            if initialize:
                os.fsync(directory)
        finally:
            connection.close()


def insert_intent(db, context, now, max_age):
    candidate = context["candidate"]
    # One stream per pull request. Changing base, branch, head or policy supersedes old evidence.
    target = f'{candidate["repository_id"]}/{candidate["pull_request"]}'
    if "provider" in candidate:
        target = candidate["provider"] + "/" + target
    request_id, attempt = uuid4().hex, uuid4().hex
    db.execute("""INSERT INTO intents_v1
        (request_id, target, context, issued_at, expires_at, attempt) VALUES (?, ?, ?, ?, ?, ?)""",
               (request_id, target, canonical(context), now, now + max_age, attempt))
    return request_id, attempt


def issue(root, context, now, max_age):
    with transaction(root, initialize=True) as db:
        return insert_intent(db, context, now, max_age)


def read_intent(db, request_id, context, now):
    row = db.execute("SELECT * FROM intents_v1 WHERE request_id = ?", (request_id,)).fetchone()
    require(row is not None, "UNKNOWN_RUN_INTENT")
    require(json.loads(row["context"]) == context, "RUN_INTENT_CONTEXT_CHANGED")
    require(row["issued_at"] <= now < row["expires_at"], "RUN_INTENT_EXPIRED")
    superseded = db.execute(
        "SELECT 1 FROM intents_v1 WHERE target = ? AND seq > ? LIMIT 1", (row["target"], row["seq"]),
    ).fetchone()
    require(superseded is None, "RUN_INTENT_SUPERSEDED")
    require(row["decision"] is None, "RUN_INTENT_REPLAY")
    return row
