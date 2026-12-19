"""Plan the supported project workflow subset, with no workload execution."""
from dataclasses import dataclass
import re
import shlex

import yaml

from .model import KEY, Refused, SHA1, canonical, digest
from .workflow import Loader

ACTIONS = {
    "actions/checkout@v4": {"ref", "fetch-depth", "sparse-checkout"},
    "actions/setup-node@v4": {"node-version", "cache", "cache-dependency-path"},
    "actions/setup-python@v5": {"python-version"},
    "pnpm/action-setup@v4": {"version"},
    "actions/upload-artifact@v4": {"name", "path", "if-no-files-found"},
    "raven-actions/actionlint@v2": set(),
    "docker/setup-buildx-action@v3": set(),
    "docker/build-push-action@v6": {"context", "file", "push", "load", "tags", "build-args", "cache-from", "cache-to"},
}
EXPRESSIONS = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
COMPARISON = re.compile(r"([A-Za-z0-9_.-]+)\s*(==|!=)\s*'([^']*)'")
NETWORKS = {"job", "vm-loopback"}
STATUS = {"success()", "failure()", "always()", "cancelled()", "!cancelled()"}
MATRIX_VALUE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./-]{0,80}")
REFERENCE = re.compile(r"(?:(?:env|matrix)\.[\w-]+|(?:needs|steps)\.[\w-]+\.outputs\.[\w-]+)")
CONTEXTS = {
    "github.sha", "github.event.pull_request.head.sha", "github.event.pull_request.base.sha",
    "github.event.pull_request.head.sha || github.sha", "github.event_name", "github.base_ref", "runner.temp",
}


def reject(where, reason):
    raise Refused(f"COMPAT_UNSUPPORTED: {where}: {reason}")


def mapping(value, where, allowed=None):
    if type(value) is not dict:
        reject(where, "expected a mapping")
    if allowed is not None and (unknown := value.keys() - set(allowed)):
        reject(where, ", ".join(sorted(unknown)))
    return value


def scalar(value, where):
    if type(value) not in (str, bool, int) or "\0" in str(value):
        reject(where, "expected literal text")
    return str(value)


def words(value, where):
    if type(value) is str:
        value = [value]
    if type(value) is not list or any(type(x) is not str for x in value) or len(value) != len(set(value)):
        reject(where, "expected distinct strings")
    return value


def bindings(value, where, matrix=(), needs=()):
    if type(value) is dict:
        for key, item in value.items():
            bindings(item, f"{where}.{key}", matrix, needs)
    elif type(value) is list:
        for item in value:
            bindings(item, where, matrix, needs)
    else:
        text = scalar(value, where)
        for ref in EXPRESSIONS.findall(text):
            if ref not in CONTEXTS and not REFERENCE.fullmatch(ref):
                reject(where, f"unknown expression {ref}")
            if ref.startswith("matrix.") and ref.split(".")[1] not in matrix:
                reject(where, f"unknown matrix key {ref}")
            if ref.startswith("needs.") and ref.split(".")[1] not in needs:
                reject(where, f"unknown dependency {ref}")
        if "${{" in EXPRESSIONS.sub("", text):
            reject(where, "invalid expression")


def condition(text, where, *, step, needs, matrix):
    if text is None:
        return None
    if type(text) is not str:
        reject(where, "expected condition text")
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    terms = tuple(part.strip() for part in text.split("&&"))
    for term in terms:
        if term in STATUS:
            continue
        match = COMPARISON.fullmatch(term)
        if not match:
            reject(where, "unsupported condition " + term)
        atom = match[1]
        parts = atom.split(".")
        if atom in {"github.event_name", "github.base_ref"}:
            continue
        if len(parts) >= 3 and parts[0] == "needs" and parts[1] in needs and (
            parts[2:] == ["result"] or len(parts) == 4 and parts[2] == "outputs"
        ):
            continue
        if len(parts) == 2 and parts[0] == "matrix" and parts[1] in matrix:
            continue
        if step and REFERENCE.fullmatch(atom) and parts[0] in {"env", "steps"}:
            continue
        reject(where, "unsupported condition " + atom)
    return terms


def applies(terms, values, statuses, *, failed=False, cancelled=False):
    """Call after needs are available. An explicit status clause controls dependency behavior."""
    function = {
        "success()": not failed and not cancelled and all(s == "success" for s in statuses.values()),
        "failure()": failed or "failure" in statuses.values(),
        "always()": True,
        "cancelled()": cancelled,
        "!cancelled()": not cancelled,
    }
    terms = terms or ()
    if not any(term in STATUS for term in terms) and not function["success()"]:
        return False
    for term in terms:
        if term in function:
            if not function[term]:
                return False
        else:
            atom, op, expected = COMPARISON.fullmatch(term).groups()
            if (values.get(atom, "") == expected) != (op == "=="):
                return False
    return True


def defaults(value, where):
    run = mapping(mapping(value, where, {"run"}).get("run", {}), where + ".run", {"shell", "working-directory"})
    if run.get("shell", "bash") != "bash":
        reject(where, "use bash")
    return run


def timer(value, where):
    if type(value) is not int or not 1 <= value <= 360:
        reject(where, "timeout must be 1–360 minutes")
    return value


def services(value, where, matrix, needs):
    for name, service in mapping(value, where).items():
        item = where + "." + name
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name):
            reject(item, "invalid service alias")
        mapping(service, item, {"image", "env", "ports", "options"})
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}", str(service.get("image", ""))):
            reject(item, "invalid service image")
        mapping(service.get("env", {}), item + ".env")
        bindings(service, item, matrix, needs)
        for port in words(service.get("ports", []), item + ".ports"):
            if not re.fullmatch(r"[1-9][0-9]{0,4}:[1-9][0-9]{0,4}", port) or any(
                int(value) > 65535 for value in port.split(":")
            ):
                reject(item, "use numeric loopback-to-service ports")
        try:
            flags = shlex.split(service.get("options", ""))
        except (ValueError, TypeError, AttributeError):
            reject(item, "invalid service options")
        if len(flags) % 2:
            reject(item, "service options must be flag and value pairs")
        for flag, arg in zip(flags[::2], flags[1::2]):
            if flag == "--tmpfs" and re.fullmatch(r"/[A-Za-z0-9/_-]+", arg):
                continue
            if flag in {"--health-cmd", "--health-interval", "--health-timeout", "--health-retries",
                        "--health-start-period"} and arg and not arg.startswith("--"):
                continue
            reject(item, f"unsupported service option {flag}")


def action(step, where, tools):
    name = step["uses"]
    if type(name) is not str or name not in ACTIONS:
        reject(where, "unknown action")
    options = mapping(step.get("with", {}), where + ".with", ACTIONS[name])
    if name == "actions/setup-node@v4":
        requested = str(options.get("node-version", "22"))
        if requested not in tools["node"]:
            reject(where, f"Node {requested} absent in the worker profile")
    if name == "actions/setup-python@v5":
        requested = str(options.get("python-version", "3.12"))
        if requested not in tools["python"]:
            reject(where, f"Python {requested} absent in the worker profile")
    if name == "docker/build-push-action@v6":
        if str(options.get("push", "false")).lower() != "false":
            reject(where, "image push is unavailable")
        if str(options.get("load", "false")).lower() not in ("true", "false"):
            reject(where, "invalid load setting")
        for setting in ("cache-from", "cache-to"):
            if any(not entry.strip().startswith("type=gha") for entry in
                   str(options.get(setting, "")).splitlines() if entry.strip()):
                reject(where, "only type=gha cache options are supported")
    if name == "actions/upload-artifact@v4" and not {"name", "path"} <= options.keys():
        reject(where, "artifact name and path are required")


def variants(job, where):
    if "strategy" not in job:
        return [(None, {})]
    strategy = mapping(job["strategy"], where, {"fail-fast", "matrix"})
    if "fail-fast" in strategy and strategy["fail-fast"] is not False:
        reject(where, "fail-fast: true is unsupported")
    matrix = mapping(strategy.get("matrix"), where + ".matrix")
    if len(matrix) != 1:
        reject(where, "use one matrix axis")
    axis, values = next(iter(matrix.items()))
    if not KEY.fullmatch(axis) or axis in {"include", "exclude"} or type(values) is not list or not 1 <= len(values) <= 32:
        reject(where, "invalid matrix")
    if any(type(x) is not str or not MATRIX_VALUE.fullmatch(x) for x in values) or len(set(values)) != len(values):
        reject(where, "invalid matrix value")
    return [(f"{i + 1:02d}", {axis: value}) for i, value in enumerate(values)]


def load(raw):
    if len(raw) > 256 * 1024:
        reject("workflow", "size limit")
    try:
        for index, token in enumerate(yaml.scan(raw)):
            if index > 48_000 or isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)):
                reject("workflow", "syntax limit or YAML alias/tag")
        return yaml.load(raw, Loader=Loader)
    except (yaml.YAMLError, UnicodeError, RecursionError) as error:
        raise Refused("COMPAT_INVALID_YAML") from error


def profile(document):
    document = mapping(document, "worker profile", {"node", "python", "vm_loopback_jobs"})
    tools = {}
    for key in ("node", "python", "vm_loopback_jobs"):
        tools[key] = words(document.get(key, []), "worker profile." + key)
        pattern = r"\d+(?:\.\d+)?" if key != "vm_loopback_jobs" else KEY
        if not all(re.fullmatch(pattern, item) for item in tools[key]):
            reject("worker profile." + key, "invalid entry")
    return tools


def validate_job(name, job, groups, tools, global_env, global_defaults):
    mapping(job, name, {"name", "runs-on", "if", "needs", "outputs", "env", "defaults",
                        "services", "strategy", "timeout-minutes", "steps"})
    if job.get("runs-on") != "ubuntu-latest":
        reject(name, "expected ubuntu-latest")
    deps = words(job.get("needs", []), name + ".needs")
    if set(deps) - groups.keys():
        reject(name, "unknown dependency")
    matrix = groups[name][0][1].keys()
    terms = condition(job.get("if"), name + ".if", step=False, needs=deps, matrix=matrix)
    env = {**global_env, **mapping(job.get("env", {}), name + ".env")}
    execution_defaults = {**global_defaults, **defaults(job.get("defaults", {}), name + ".defaults")}
    for label, value in (("env", env), ("defaults", execution_defaults), ("outputs", job.get("outputs", {}))):
        bindings(mapping(value, name + "." + label), name + "." + label, matrix, deps)
    services(job.get("services", {}), name + ".services", matrix, deps)
    if name in tools["vm_loopback_jobs"] and job.get("services"):
        reject(name, "shared VM loopback cannot be combined with services")
    steps = job.get("steps")
    if type(steps) is not list or not 1 <= len(steps) <= 128:
        reject(name, "expected 1–128 steps")
    for number, step in enumerate(steps, 1):
        where = f"{name}.steps[{number}]"
        mapping(step, where, {"name", "id", "if", "run", "uses", "with", "env", "working-directory",
                               "timeout-minutes", "shell"})
        if ("run" in step) == ("uses" in step) or step.get("shell", "bash") != "bash":
            reject(where, "use one action or a bash run")
        if "timeout-minutes" in step:
            timer(step["timeout-minutes"], where)
        if "uses" in step:
            action(step, where, tools)
        elif type(step["run"]) is not str or "with" in step:
            reject(where, "invalid run step")
        mapping(step.get("env", {}), where + ".env")
        condition(step.get("if"), where, step=True, needs=deps, matrix=matrix)
        bindings({k: v for k, v in step.items() if k != "if"}, where, matrix, deps)
    return deps, terms, env, execution_defaults


def plan(raw, tool_profile, *, head, base, event, base_ref, tree=None):
    tools = profile(tool_profile)
    if (not SHA1.fullmatch(head) or not SHA1.fullmatch(base) or (tree and not SHA1.fullmatch(tree))
            or event not in {"pull_request", "push", "workflow_dispatch"} or not KEY.fullmatch(base_ref)):
        reject("source", "expected exact head, base, optional checkout commit and explicit event")
    workflow = mapping(load(raw), "workflow", {"name", "on", "env", "defaults", "jobs", "concurrency", "permissions"})
    if workflow.get("permissions", {}) not in ({}, {"contents": "read"}):
        reject("workflow.permissions", "no provider credentials are granted")
    # Hosted trigger filters and concurrency names are descriptive here. A trusted controller selects the event.
    jobs = mapping(workflow.get("jobs"), "workflow.jobs")
    if not 1 <= len(jobs) <= 32 or any(not KEY.fullmatch(name) or "--" in name for name in jobs):
        reject("workflow.jobs", "invalid job ID or count")
    selections = {name: variants(mapping(job, name), name + ".strategy") for name, job in jobs.items()}
    if not set(tools["vm_loopback_jobs"]) <= jobs.keys():
        reject("worker profile.vm_loopback_jobs", "unknown job")
    group_ids = {name: [name if label is None else f"{name}--{label}" for label, _ in cases]
                 for name, cases in selections.items()}
    if sum(map(len, group_ids.values())) > 32:
        reject("workflow.jobs", "expanded job count")
    env = mapping(workflow.get("env", {}), "workflow.env")
    run_defaults = defaults(workflow.get("defaults", {}), "workflow.defaults")
    rows = {}
    for name, job in jobs.items():
        deps, terms, job_env, job_defaults = validate_job(name, job, selections, tools, env, run_defaults)
        rows[name] = [
            {"id": case, "job": name, "matrix": values, "needs": list(dep for group in deps for dep in group_ids[group]),
             "needs_groups": {group: group_ids[group] for group in deps}, "when": terms, "env": job_env,
             "defaults": job_defaults, "steps": job["steps"], "outputs": job.get("outputs", {}),
             "services": job.get("services", {}), "timeout": timer(job.get("timeout-minutes", 60), name),
             "network": "vm-loopback" if name in tools["vm_loopback_jobs"] else "job"}
            for case, (_, values) in zip(group_ids[name], selections[name])
        ]
    ordered = []
    remaining = list(rows)
    while remaining:
        ready = [name for name in remaining if not set(rows[name][0]["needs_groups"]) & set(remaining)]
        if not ready:
            reject("workflow.jobs", "dependency cycle")
        for name in ready:
            ordered.extend(rows[name])
            remaining.remove(name)
    return {"schema": 1, "workflow_sha256": digest(raw), "tool_profile_sha256": digest(canonical(tools)),
            "source": {"head": head, "base": base, "checkout": tree or head, "event": event, "base_ref": base_ref},
            "jobs": ordered}
