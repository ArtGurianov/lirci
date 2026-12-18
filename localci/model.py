from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re


class Refused(ValueError):
    """Invalid input or an environment which may not run trusted workloads."""


KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,47}")
ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,47}")
HEX256 = re.compile(r"[0-9a-f]{64}")
SHA1 = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Step:
    name: str
    run: str | None
    env: dict[str, str]


@dataclass(frozen=True)
class Job:
    id: str
    needs: tuple[str, ...]
    seconds: int
    steps: tuple[Step, ...]
    env: dict[str, str]


@dataclass(frozen=True)
class Plan:
    jobs: tuple[Job, ...]

    def document(self):
        return {"schema": 1, "jobs": [asdict(job) for job in self.jobs]}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(data):
    return sha256(data).hexdigest()


def exact_plan_id(plan):
    return digest(canonical(plan.document()))
