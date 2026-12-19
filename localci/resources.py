"""Warm immutable OCI resources in the dedicated Lima Docker engine."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex

import yaml

from .model import HEX256, KEY, Refused, canonical, digest
from .policy import fields, matches, require
from .workflow import Loader


COMPONENT = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
OCI_REF = re.compile(rf"{COMPONENT}(?:\.{COMPONENT})*(?::[0-9]{{1,5}})?"
                     rf"(?:/{COMPONENT})+@sha256:[a-f0-9]{{64}}")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
PLATFORMS = ("linux/arm64", "linux/amd64")
DOCKER = "sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin docker --host unix:///run/docker.sock"


@dataclass(frozen=True)
class Resource:
    name: str
    ref: str
    platform: str
    preset: str = "oci"


def add_arguments(parser):
    commands = parser.add_subparsers(dest="cache_action", required=True)
    for action in ("warm", "status"):
        command = commands.add_parser(action)
        command.add_argument("--config", type=Path, default=Path("lirci.resources.yml"))
        command.add_argument("--profile", default="default", help="resource selection in the current dedicated VM")


def document(path):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    reason = "CACHE_CONFIG_INVALID"
    require(len(raw) <= 65536, reason)
    try:
        require(not any(isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken,
                                           yaml.tokens.TagToken)) for token in yaml.scan(raw)), reason)
        return yaml.load(raw, Loader=Loader)
    except (yaml.YAMLError, UnicodeError, RecursionError) as error:
        raise Refused(reason) from error


def load_config(path, profile):
    config = document(path)
    reason = "CACHE_CONFIG_INVALID"
    fields(config, "schema profiles images toolchains", reason)
    require(type(config["schema"]) is int and config["schema"] == 1, reason)
    profiles, images, toolchains = (config[key] for key in ("profiles", "images", "toolchains"))
    for mapping in (profiles, images, toolchains):
        require(type(mapping) is dict and len(mapping) <= 32
                and all(matches(KEY, name) for name in mapping), reason)
    require(not images.keys() & toolchains.keys(), reason)
    resources = {"images": {}, "toolchains": {}}
    for group, records in (("images", images), ("toolchains", toolchains)):
        for name, row in records.items():
            preset = group == "toolchains"
            fields(row, "ref platform preset" if preset else "ref platform", reason)
            require(matches(OCI_REF, row["ref"]) and len(row["ref"]) <= 255
                    and ("." in row["ref"].split("/", 1)[0] or ":" in row["ref"].split("/", 1)[0])
                    and row["platform"] in PLATFORMS, reason)
            if preset:
                require(row["preset"] == "playwright"
                        and row["ref"].startswith("mcr.microsoft.com/playwright@"), reason)
            resources[group][name] = Resource(name, row["ref"], row["platform"], row.get("preset", "oci"))
    for selection in profiles.values():
        fields(selection, "images toolchains", reason)
        for group, names in selection.items():
            require(type(names) is list and all(type(name) is str and name in resources[group] for name in names)
                    and len(names) == len(set(names)), reason)
        require(selection["images"] or selection["toolchains"], reason)
    require(profile in profiles, "CACHE_UNKNOWN_PROFILE")
    return [resources[group][name] for group in ("images", "toolchains") for name in profiles[profile][group]]


def command(backend, args, seconds=30):
    return backend.execute(DOCKER + " " + shlex.join(args), seconds, 256 * 1024)


def inspect(backend, resource):
    code, output = command(backend, ["image", "inspect", "--platform", resource.platform,
                                     "--format", "{{json .}}", resource.ref])
    if code:
        if b"No such image" in output or b"No such object" in output or b"does not provide the specified platform" in output:
            return None
        raise Refused(f"CACHE_INSPECT_FAILED: {resource.name}")
    try:
        row = json.loads(output)
        require(type(row) is dict and matches(DIGEST, row.get("Id")) and type(row.get("Size")) is int
                and row["Size"] >= 0 and f'{row.get("Os")}/{row.get("Architecture")}' == resource.platform,
                f"CACHE_IMAGE_MISMATCH: {resource.name}")
        # Inspect is addressed by the exact pinned ref. Docker may omit the registry prefix for Docker Hub.
        names = row.get("RepoDigests") or []
        equivalents = {resource.ref}
        if resource.ref.startswith("docker.io/"):
            equivalents.add(resource.ref.removeprefix("docker.io/"))
        if resource.ref.startswith("docker.io/library/"):
            equivalents.add(resource.ref.removeprefix("docker.io/library/"))
        require(type(names) is list and any(name in names for name in equivalents),
                f"CACHE_IMAGE_MISMATCH: {resource.name}")
        descriptor = row.get("Descriptor") or {}
        result = {"image_id": row["Id"], "size_bytes": row["Size"]}
        if matches(DIGEST, descriptor.get("digest")):
            result["descriptor_digest"] = descriptor["digest"]
        return result
    except (ValueError, KeyError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused(f"CACHE_INSPECT_INVALID: {resource.name}") from error


def dispatch(args, backend_factory):
    resources = load_config(args.config, args.profile)
    backend = backend_factory()
    rows = []
    with backend.lease() as finish:
        for resource in resources:
            current = inspect(backend, resource)
            state = "hit" if current else "miss"
            if current is None and args.cache_action == "warm":
                code, _ = command(backend, ["image", "pull", "--platform", resource.platform, resource.ref], 600)
                if code:
                    finish.append(True)
                    raise Refused(f"CACHE_PULL_FAILED: {resource.name} ({resource.ref}, exit {code})")
                current = inspect(backend, resource)
                require(current is not None, f"CACHE_PULL_UNCONFIRMED: {resource.name}")
                state = "pulled"
            identity = {"ref": resource.ref, "platform": resource.platform, "preset": resource.preset}
            rows.append({"name": resource.name, **identity, "resource_sha256": digest(canonical(identity)),
                         "state": state, "download_requested": state == "pulled", **(current or {})})
        finish.append(True)
    return {"schema": 1, "profile": args.profile, "backend_sha256": backend.fingerprint, "resources": rows}
