"""Resolve the optional diagnostic manifest from the reviewed launcher."""
from pathlib import Path
import subprocess

from . import compat
from .model import KEY, Refused, digest
from .policy import COMPAT_ADAPTER_PATH, fields, matches, path_is_relative, require
from .source import git, git_env, prove

DEFAULT_ADAPTER = "scripts/ci-local/lirci.json"
DEFAULT_PARALLEL = 2
PARALLEL = (1, 2, 4)
LIMIT = 64 * 1024


def add_selection(parser, *, required=False):
    parser.add_argument("--manifest", required=required, help="YAML path in the reviewed launcher")
    parser.add_argument("--profile", help="execution profile in the manifest (default: default, if present)")


def add_parallel(parser):
    parser.add_argument("--parallel", type=int, choices=PARALLEL, help="override the scheduling slot count")


def add_arguments(parser):
    commands = parser.add_subparsers(dest="config_action", required=True)
    validate = commands.add_parser("validate", help="validate a local YAML file without executing it")
    validate.add_argument("--manifest", type=Path, default=Path("lirci.yml"))
    show = commands.add_parser("show", help="show effective values from the reviewed launcher")
    show.add_argument("--resolved", required=True, action="store_true")
    show.add_argument("--repo", type=Path, default=Path("."))
    show.add_argument("--launcher", required=True)
    add_selection(show, required=True)
    add_parallel(show)


def yaml_path(value):
    return path_is_relative(value) and value.endswith((".yml", ".yaml"))


def parse(raw):
    require(len(raw) <= LIMIT, "MANIFEST_SIZE_LIMIT")
    try:
        document = compat.load(raw)
    except Refused as error:
        raise Refused("MANIFEST_YAML: " + str(error)) from error
    require(type(document) is dict and {"schema", "adapter"} <= document.keys()
            and document.keys() <= {"schema", "adapter", "resources", "profiles"}, "MANIFEST_KEYS")
    require(type(document["schema"]) is int and document["schema"] == 1, "MANIFEST_SCHEMA")
    require(matches(COMPAT_ADAPTER_PATH, document["adapter"]), "MANIFEST_ADAPTER_PATH")
    if "resources" in document:
        resources = document["resources"]
        fields(resources, "file profile", "MANIFEST_RESOURCES")
        require(yaml_path(resources["file"]) and matches(KEY, resources["profile"]), "MANIFEST_RESOURCES")
    profiles = document.get("profiles", {})
    require(type(profiles) is dict and len(profiles) <= 32, "MANIFEST_PROFILES")
    for name, profile in profiles.items():
        require(matches(KEY, name), "MANIFEST_PROFILE_NAME")
        fields(profile, "parallel", f"MANIFEST_PROFILE_KEYS: {name}")
        slots = profile["parallel"]
        require(type(slots) is int and slots in PARALLEL, f"MANIFEST_PROFILE_PARALLEL: {name}")
    return document


def launcher_bytes(repo, launcher, path):
    require(yaml_path(path), "MANIFEST_PATH")
    prove(repo, launcher, None)
    entry = subprocess.check_output(git(repo, "ls-tree", "--full-tree", "-l", "-z", launcher, "--", path),
                                    env=git_env(), timeout=12)
    metadata, _, name = entry.partition(b"\t")
    parts = metadata.split()
    require(name == path.encode("ascii") + b"\0" and len(parts) == 4
            and parts[0] in {b"100644", b"100755"} and parts[1] == b"blob", "MANIFEST_LAUNCHER_FILE")
    size = int(parts[3])
    require(0 < size <= LIMIT, "MANIFEST_SIZE_LIMIT")
    raw = subprocess.check_output(git(repo, "cat-file", "blob", parts[2].decode("ascii")),
                                  env=git_env(), timeout=12)
    require(len(raw) == size, "MANIFEST_LAUNCHER_FILE")
    return raw


def resolve(args):
    settings = {
        "adapter": {"value": DEFAULT_ADAPTER, "source": "default"},
        "parallel": {"value": DEFAULT_PARALLEL, "source": "default"},
    }
    result = {"schema": 1, "settings": settings}
    adapter = getattr(args, "adapter", None)
    if args.manifest is None:
        require(args.profile is None, "MANIFEST_REQUIRED_FOR_PROFILE")
        if adapter is not None:
            settings["adapter"] = {"value": adapter, "source": "cli"}
    else:
        require(adapter is None, "MANIFEST_CONFLICT: --adapter and --manifest")
        raw = launcher_bytes(args.repo, args.launcher, args.manifest)
        document = parse(raw)
        profiles = document.get("profiles", {})
        profile = args.profile
        if profile is None and "default" in profiles:
            profile = "default"
        if profile is not None:
            require(profile in profiles, "MANIFEST_UNKNOWN_PROFILE")
            settings["parallel"] = {"value": profiles[profile]["parallel"], "source": "profile"}
        settings["adapter"] = {"value": document["adapter"], "source": "manifest"}
        if "resources" in document:
            settings["resources"] = {"value": document["resources"], "source": "manifest"}
        result.update(manifest={"file": args.manifest, "launcher": args.launcher, "sha256": digest(raw)},
                      profile=profile)
    parallel = getattr(args, "parallel", None)
    if parallel is not None:
        settings["parallel"] = {"value": parallel, "source": "cli"}
    return result


def dispatch(args):
    if args.config_action == "validate":
        with args.manifest.open("rb") as stream:
            parse(stream.read(LIMIT + 1))
        return {"schema": 1, "valid": True, "manifest": str(args.manifest)}
    return resolve(args)
