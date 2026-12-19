"""Strict local workflow subset. Unsupported GitHub syntax never becomes a no-op."""
import re
import yaml
from yaml.nodes import MappingNode

from .model import ENV, KEY, OCI_PLATFORMS, Image, Job, Plan, Refused, Service, Step, pinned_image

LIMIT = 128 * 1024
MAX_JOBS = 32
EXPR = re.compile(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_]{0,47})\s*\}\}")
RESERVED = {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "IFS", "ENV",
            "BASH_ENV", "CDPATH", "GIT_DIR", "GIT_CONFIG", "LD_PRELOAD", "LD_LIBRARY_PATH"}


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        if not isinstance(node, MappingNode):
            refuse("expected YAML mapping")
        out = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if type(key) is not str or key in out:
                refuse("duplicate or non-string YAML key")
            out[key] = self.construct_object(value_node, deep=deep)
        return out


# Match GitHub's string 'on' and keep YAML booleans explicit. Don't mutate SafeLoader globally.
Loader.yaml_implicit_resolvers = {
    key: [(tag, pattern) for tag, pattern in rows if tag != "tag:yaml.org,2002:bool"]
    for key, rows in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool",
                             re.compile(r"^(?:true|false)$"), list("tf"))


def refuse(message):
    raise Refused("WORKFLOW_UNSUPPORTED: " + message)


def keys(value, allowed, where):
    if type(value) is not dict:
        refuse(where + " must be a mapping")
    extra = sorted(value.keys() - set(allowed))
    if extra:
        refuse(where + " keys " + ", ".join(extra))
    return value


def scalar(value, where, maxlen=16000):
    if type(value) is not str or not value.strip() or "\0" in value or len(value) > maxlen:
        refuse(where + " must be a bounded nonempty string")
    return value


def expand(value, matrix, where):
    s = scalar(value, where)
    def replace(match):
        if match[1] not in matrix:
            refuse(where + ": unknown matrix variable")
        return matrix[match[1]]
    s = EXPR.sub(replace, s)
    if "${{" in s:
        refuse(where + ": expression outside the local subset")
    return s


def env(value, matrix, where):
    value = keys(value, value.keys() if type(value) is dict else (), where)
    if len(value) > 24:
        refuse(where + " has too many variables")
    out = {}
    for name, val in value.items():
        if not ENV.fullmatch(name) or name in RESERVED or name.startswith(
            ("LOCAL_CI_", "GITHUB_", "DOCKER_", "BUILDX_", "SSH_", "LIMA_", "GIT_", "CI")
        ):
            refuse(where + ": reserved environment variable " + name)
        out[name] = expand(val, matrix, where)
    return out


def variants(value, where):
    value = keys(value, {"matrix", "fail-fast"}, where)
    if value.get("fail-fast") is not False:
        refuse(where + ": matrix requires explicit fail-fast: false")
    m = value.get("matrix")
    if type(m) is not dict or len(m) != 1:
        refuse(where + ": exactly one matrix axis")
    axis, vals = next(iter(m.items()))
    if not ENV.fullmatch(axis) or axis in {"include", "exclude"} or type(vals) is not list:
        refuse(where + ": invalid matrix axis")
    if not 1 <= len(vals) <= 8 or any(
        type(item) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,15}", item)
        for item in vals
    ) or len(set(vals)) != len(vals):
        refuse(where + ": use 1–8 distinct, quoted, shell-safe string values")
    return [("--" + item, {axis: item}) for item in vals]


def image(value, where):
    ref, platform = value.get("image"), value.get("platform", "linux/arm64")
    if not pinned_image(ref) or platform not in OCI_PLATFORMS:
        refuse(where + ": use an OCI digest reference and a supported Linux platform")
    return Image(ref, platform)


def argv(value, where):
    if type(value) is not list or not 1 <= len(value) <= 16:
        refuse(where + ": expected 1–16 command arguments")
    args = tuple(scalar(arg, where, 1024) for arg in value)
    if any("${{" in arg for arg in args):
        refuse(where + ": command arguments are literal")
    return args


def services(values, matrix, where):
    if type(values) is not dict or len(values) > 4:
        refuse(where + ": expected a mapping of up to four services")
    result = []
    for name, value in values.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}[a-z0-9]|[a-z]", name):
            refuse(where + ": use lowercase DNS labels for aliases")
        scoped = where + "." + name
        value = keys(value, {"image", "platform", "env", "command", "ready"}, scoped)
        ready = keys(value.get("ready"), {"command", "timeout-seconds"}, scoped + ".ready")
        seconds = ready.get("timeout-seconds", 30)
        if type(seconds) is not int or not 1 <= seconds <= 120:
            refuse(scoped + ".ready.timeout-seconds must be an integer 1–120")
        result.append(Service(name, image(value, scoped), env(value.get("env", {}), matrix, scoped + ".env"),
                              argv(value["command"], scoped + ".command") if "command" in value else (),
                              argv(ready.get("command"), scoped + ".ready.command"), seconds))
    return tuple(result)


def parse(data):
    if len(data) > LIMIT:
        refuse("workflow size")
    try:
        # Reject aliases, anchors and explicit tags before construction, with a token bound.
        for n, token in enumerate(yaml.scan(data)):
            if n > 16000 or isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken,
                                               yaml.tokens.TagToken)):
                refuse("YAML aliases, anchors, explicit tags and oversized syntax are unsupported")
        doc = yaml.load(data, Loader=Loader)
    except (yaml.YAMLError, RecursionError, UnicodeError) as error:
        raise Refused("WORKFLOW_INVALID_YAML") from error
    doc = keys(doc, {"name", "on", "env", "jobs"}, "workflow")
    if "name" in doc:
        scalar(doc["name"], "workflow.name", 120)
    events = doc.get("on", [])
    if type(events) is str:
        events = [events]
    if type(events) is not list or any(type(e) is not str or e not in
        {"push", "pull_request", "workflow_dispatch"} for e in events) or len(events) != len(set(events)):
        refuse("on supports only a scalar/list of literal bare events; no filters")
    common = env(doc.get("env", {}), {}, "workflow.env")
    rawjobs = doc.get("jobs")
    if type(rawjobs) is not dict or not 1 <= len(rawjobs) <= MAX_JOBS:
        refuse("jobs must be a nonempty bounded mapping")
    pieces, dependencies = {}, {}
    for jid, value in rawjobs.items():
        if not KEY.fullmatch(jid) or "--" in jid:
            refuse("invalid job ID")
        value = keys(value, {"name", "runs-on", "needs", "timeout-minutes", "strategy",
                             "steps", "env", "container", "services"}, jid)
        if "name" in value:
            scalar(value["name"], jid + ".name", 120)
        if value.get("runs-on") != "ubuntu-latest":
            refuse(jid + ".runs-on must be the literal ubuntu-latest")
        container = None
        if "container" in value:
            container = image(keys(value["container"], {"image", "platform"}, jid + ".container"),
                              jid + ".container")
        if "services" in value and container is None:
            refuse(jid + ".services requires a job container")
        required = value.get("needs", [])
        if type(required) is str:
            required = [required]
        if (type(required) is not list or any(type(k) is not str or k not in rawjobs for k in required)
                or len(required) != len(set(required))):
            refuse(jid + ".needs must list distinct known job IDs")
        dependencies[jid] = tuple(required)
        minutes = value.get("timeout-minutes", 10)
        if type(minutes) is not int or not 1 <= minutes <= 60:
            refuse(jid + ".timeout-minutes must be an integer 1–60")
        steps = value.get("steps")
        if type(steps) is not list or not 1 <= len(steps) <= 32:
            refuse(jid + ".steps must contain 1–32 entries")
        pieces[jid] = []
        for suffix, matrix in (variants(value["strategy"], jid + ".strategy") if
                               "strategy" in value else [("", {})]):
            expanded = []
            for n, step in enumerate(steps, 1):
                where = f"{jid}.steps[{n}]"
                step = keys(step, {"name", "uses", "run", "env", "shell"}, where)
                name = expand(step.get("name", f"step-{n}"), matrix, where + ".name")
                if len(name) > 120 or any(ord(char) < 32 for char in name):
                    refuse(where + ".name is not single-line printable text")
                if "uses" in step:
                    if (n != 1 or step["uses"] != "actions/checkout@v4"
                            or set(step) - {"name", "uses"}):
                        refuse(where + ": only optionless first actions/checkout@v4 is supported")
                    expanded.append(Step(name, None, {}))
                else:
                    if step.get("shell", "bash") != "bash" or "run" not in step:
                        refuse(where + ": a Bash run is required")
                    expanded.append(Step(name, expand(step["run"], matrix, where + ".run"),
                                         env(step.get("env", {}), matrix, where + ".env")))
            if all(step.run is None for step in expanded):
                refuse(jid + ": no run steps")
            pieces[jid].append(Job(jid + suffix, (), minutes * 60, tuple(expanded),
                                   {**common, **env(value.get("env", {}), matrix, jid + ".env")},
                                   container, services(value.get("services", {}), matrix, jid + ".services")))
    jobs = tuple(Job(job.id, tuple(p.id for need in dependencies[jid] for p in pieces[need]),
                     job.seconds, job.steps, job.env, job.container, job.services)
                 for jid, group in pieces.items() for job in group)
    if len(jobs) > MAX_JOBS:
        refuse("expanded job count")
    deps = {job.id: set(job.needs) for job in jobs}
    remaining = set(deps)
    while remaining:
        ready = {name for name in remaining if not (deps[name] & remaining)}
        if not ready:
            refuse("cyclic job graph")
        remaining -= ready
    return Plan(jobs)
