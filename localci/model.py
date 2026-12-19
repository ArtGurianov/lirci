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
OCI_COMPONENT = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
OCI_REF = re.compile(rf"{OCI_COMPONENT}(?:\.{OCI_COMPONENT})*(?::[0-9]{{1,5}})?"
                     rf"(?:/{OCI_COMPONENT})+@sha256:[a-f0-9]{{64}}")
OCI_PLATFORMS = ("linux/arm64", "linux/amd64")


def pinned_image(ref):
    return (type(ref) is str and len(ref) <= 255 and OCI_REF.fullmatch(ref) is not None
            and any(char in ref.split("/", 1)[0] for char in ".:"))


@dataclass(frozen=True)
class Step:
    name: str
    run: str | None
    env: dict[str, str]


@dataclass(frozen=True)
class Image:
    ref: str
    platform: str


@dataclass(frozen=True)
class Service:
    name: str
    image: Image
    env: dict[str, str]
    command: tuple[str, ...]
    ready: tuple[str, ...]
    ready_seconds: int


@dataclass(frozen=True)
class Job:
    id: str
    needs: tuple[str, ...]
    seconds: int
    steps: tuple[Step, ...]
    env: dict[str, str]
    container: Image | None = None
    services: tuple[Service, ...] = ()


@dataclass(frozen=True)
class Plan:
    jobs: tuple[Job, ...]

    def document(self):
        jobs = []
        for job in self.jobs:
            row = asdict(job)
            if job.container is None:
                # Preserve the plan representation for existing VM-shell jobs.
                del row["container"], row["services"]
            jobs.append(row)
        return {"schema": 1, "jobs": jobs}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(data):
    return sha256(data).hexdigest()


def exact_plan_id(plan):
    return digest(canonical(plan.document()))
