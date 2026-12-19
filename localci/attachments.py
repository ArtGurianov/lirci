"""Bounded file exchange for a compatibility job. Paths are never unpacked."""
import os
from pathlib import Path, PurePosixPath
import re
import stat

from .model import HEX256, Refused, digest
from .receipt import private_dir, read_at, write_atomic

FILE_LIMIT = 48 * 1024 * 1024
TOTAL_LIMIT = 96 * 1024 * 1024
COUNT_LIMIT = 512
NAME = re.compile(r"[A-Za-z0-9._-]{1,160}")


def safe_name(name):
    if type(name) is not str:
        raise Refused("ARTIFACT_PATH_INVALID")
    parts = PurePosixPath(name).parts
    if (len(name) > 512 or len(parts) < 2 or "/".join(parts) != name
            or any(bit in (".", "..") or not NAME.fullmatch(bit) for bit in parts)):
        raise Refused("ARTIFACT_PATH_INVALID")
    return parts


def manifest(entries):
    if type(entries) is not dict or len(entries) > COUNT_LIMIT:
        raise Refused("ARTIFACT_COUNT_LIMIT")
    total = 0
    for name, info in entries.items():
        safe_name(name)
        if (type(info) is not dict or info.keys() != {"size", "sha256"}
                or type(info["size"]) is not int or not 0 <= info["size"] <= FILE_LIMIT
                or type(info["sha256"]) is not str or not HEX256.fullmatch(info["sha256"])):
            raise Refused("ARTIFACT_METADATA_INVALID")
        total += info["size"]
    if total > TOTAL_LIMIT:
        raise Refused("ARTIFACT_TOTAL_LIMIT")
    return entries


def publish(chunk, repository, info):
    if len(chunk) != info["size"] or digest(chunk) != info["sha256"]:
        raise Refused("ARTIFACT_BLOB_CHANGED")
    name = info["sha256"]
    with private_dir(repository) as fd:
        try:
            existing = read_at(fd, name, FILE_LIMIT)
        except FileNotFoundError:
            write_atomic(repository, name, chunk)
        else:
            if existing != chunk:
                raise Refused("ARTIFACT_BLOB_CHANGED")


def verified(repository, info):
    try:
        with private_dir(repository) as fd:
            data = read_at(fd, info["sha256"], FILE_LIMIT)
    except OSError as error:
        raise Refused("ARTIFACT_BLOB_UNAVAILABLE") from error
    if len(data) != info["size"] or digest(data) != info["sha256"]:
        raise Refused("ARTIFACT_BLOB_CHANGED")
    return data


def guest_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > FILE_LIMIT:
            raise Refused("ARTIFACT_FILE_REFUSED")
        data = stream.read(FILE_LIMIT + 1)
        if len(data) != info.st_size:
            raise Refused("ARTIFACT_FILE_CHANGED")
    return data


def collect(root, name, requested, source, temporary, existing):
    if not NAME.fullmatch(name) or name in (".", ".."):
        raise Refused("ARTIFACT_NAME_INVALID")
    sources = []
    for line in requested.splitlines():
        if not line.strip():
            continue
        path = source / line.strip()
        resolved = path.resolve()
        if path.is_symlink() or not (resolved.is_relative_to(source) or resolved.is_relative_to(temporary)):
            raise Refused("ARTIFACT_SOURCE_REFUSED")
        if resolved.is_dir():
            for child in sorted(resolved.rglob("*")):
                if child.is_symlink():
                    raise Refused("ARTIFACT_SOURCE_REFUSED")
                if child.is_file():
                    sources.append((child, child.relative_to(resolved).as_posix()))
        elif resolved.is_file():
            sources.append((resolved, resolved.name))
    for file, relative in sources:
        logical = name + "/" + relative
        target = root.joinpath(*safe_name(logical))
        if logical in existing:
            raise Refused("ARTIFACT_DUPLICATE")
        data = guest_file(file)
        info = {"sha256": digest(data), "size": len(data)}
        manifest({**existing, logical: info})
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
        existing[logical] = info
    return bool(sources)
