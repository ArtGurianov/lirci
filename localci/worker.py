"""Execute one compiled workflow case. Scheduling and custody live in the controller."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from .attachments import collect
from .compat import EXPRESSIONS, applies, condition
from .model import KEY, Refused, canonical

CONTROL_LIMIT = 256 * 1024
OUTPUT_LIMIT = 32 * 1024
SAFE_EXPANSION = re.compile(r"[A-Za-z0-9_./:-]*")
PYTHON_BIN = Path("/opt/py/bin")
CHECK_PYTHON = """
import sys
expected = sys.argv[1]
actual = '.'.join(map(str, sys.version_info[:2]))
if not (actual == expected or actual.split('.')[0] == expected):
    sys.exit(f'WORKER_PYTHON_VERSION_MISMATCH: expected {expected}, found {actual}')
"""


def command_lines(path):
    with path.open("rb") as stream:
        raw = stream.read(OUTPUT_LIMIT + 1)
    if len(raw) > OUTPUT_LIMIT:
        raise Refused("WORKER_STEP_FILE_LIMIT")
    return raw.decode().splitlines()


def fields_file(path):
    result = {}
    lines = iter(command_lines(path))
    for line in lines:
        if not line:
            continue
        if "=" in line and ("<<" not in line or line.index("=") < line.index("<<")):
            key, value = line.split("=", 1)
        elif "<<" in line:
            key, end = line.split("<<", 1)
            body = []
            for part in lines:
                if part == end:
                    break
                body.append(part)
            else:
                raise Refused("WORKER_STEP_FILE_UNTERMINATED")
            value = "\n".join(body)
        else:
            raise Refused("WORKER_STEP_FILE_INVALID")
        if not KEY.fullmatch(key) or "\0" in value:
            raise Refused("WORKER_STEP_FILE_INVALID")
        result[key] = value
    return result


def expanded(text, values, *, shell=False):
    def replace(match):
        atom = match[1]
        value = values.get(atom, "")
        if shell and not SAFE_EXPANSION.fullmatch(value):
            raise Refused("WORKER_UNSAFE_SHELL_EXPANSION: use step.env for " + atom)
        return value

    if type(text) is bool:
        return str(text).lower()
    return EXPRESSIONS.sub(replace, str(text))


def process(argv, timeout, *, cwd, env, log):
    if timeout <= 0:
        raise Refused("WORKER_JOB_TIMEOUT")
    with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                          stderr=log, start_new_session=True) as child:
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            raise Refused("WORKER_STEP_TIMEOUT") from error
        if code:
            raise Refused(f"WORKER_STEP_EXIT {code}")


def tool_path(env, step_env, path, alternatives):
    if not Path(path).is_dir():
        raise Refused("WORKER_TOOL_MISSING: " + path)
    env["PATH"] = ":".join([path, *(item for item in env["PATH"].split(":") if item not in alternatives)])
    step_env["PATH"] = env["PATH"]


def run_action(action, options, case, env, step_env, cwd, out, temporary, artifacts, invoke):
    name = action.split("@", 1)[0]
    if name == "actions/checkout":
        if options.get("ref", case["checkout"]) != case["checkout"]:
            raise Refused("WORKER_CHECKOUT_REF_MISMATCH")
    elif name == "actions/setup-node":
        path = "/opt/node" + options.get("node-version", "22") + "/bin"
        tool_path(env, step_env, path, {"/opt/node20/bin", "/opt/node22/bin", path})
    elif name == "actions/setup-python":
        interpreter = PYTHON_BIN / "python"
        if not interpreter.is_file():
            raise Refused("WORKER_TOOL_MISSING: " + str(interpreter))
        invoke([str(interpreter), "-I", "-c", CHECK_PYTHON, options.get("python-version", "3.12")])
        tool_path(env, step_env, str(PYTHON_BIN), {str(PYTHON_BIN)})
    elif name == "pnpm/action-setup":
        pinned = (f'pnpm@{options["version"]}' if options.get("version") else
                  json.loads((cwd / "package.json").read_text())["packageManager"])
        invoke(["corepack", "prepare", pinned, "--activate"])
    elif name == "raven-actions/actionlint":
        invoke(["actionlint"])
    elif name == "docker/setup-buildx-action":
        invoke(["docker", "buildx", "version"])
    elif name == "docker/build-push-action":
        args = ["docker", "buildx", "build", "--builder=default", "--progress=plain"]
        for flag, value in (("--platform", step_env.get("DOCKER_DEFAULT_PLATFORM")), ("-f", options.get("file"))):
            if value:
                args.extend((flag, value))
        for flag, key in (("--build-arg", "build-args"), ("-t", "tags")):
            for field in options.get(key, "").splitlines():
                if field.strip():
                    args.extend((flag, field.strip()))
        if options.get("load", "false").lower() == "true":
            args.append("--load")
        invoke([*args, options.get("context", ".")])
    elif name == "actions/upload-artifact":
        found = collect(out / "files", options["name"], options["path"], cwd, temporary, artifacts)
        if not found and options.get("if-no-files-found") == "error":
            raise Refused("WORKER_ARTIFACT_MISSING: " + options["name"])
    else:
        raise Refused("WORKER_ACTION_UNSUPPORTED")


def runtime_values(case, node, inputs, temporary):
    source = case["source"]
    values = {"github.sha": source["checkout"], "github.event.pull_request.head.sha": source["head"],
              "github.event.pull_request.base.sha": source["base"], "github.event_name": source["event"],
              "github.base_ref": source["base_ref"], "runner.temp": str(temporary)}
    values["github.event.pull_request.head.sha || github.sha"] = source["head"]
    values.update({"matrix." + key: item for key, item in node["matrix"].items()})
    for name, value in inputs.items():
        values[f"needs.{name}.result"] = value["status"]
        for key, item in value["outputs"].items():
            values[f"needs.{name}.outputs.{key}"] = item
    return values, {name: item["status"] for name, item in inputs.items()}


def run(case, cwd, out, temporary, *, environment):
    """Run on a freshly prepared checkout. Returns metadata for the controller to verify."""
    node = case["node"]
    source = case["source"]
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=cwd, text=True).strip()
    if actual != source["checkout"]:
        raise Refused("WORKER_SOURCE_MISMATCH")
    temporary.mkdir(mode=0o700)
    out.mkdir(mode=0o700)
    runner_temp = temporary / "runner"
    runner_temp.mkdir()
    files = {key: temporary / key for key in ("env", "path", "output", "summary")}
    for file in files.values():
        file.touch(mode=0o600)
    env = {**environment, "CI": "true", "GITHUB_SHA": source["checkout"], "CI_BASE_SHA": source["base"],
           "GITHUB_EVENT_NAME": source["event"], "GITHUB_WORKSPACE": str(cwd), "RUNNER_TEMP": str(runner_temp),
           "GITHUB_ENV": str(files["env"]), "GITHUB_PATH": str(files["path"]),
           "GITHUB_STEP_SUMMARY": str(files["summary"])}
    values, need_status = runtime_values(case, node, case["needs"], runner_temp)
    step_env = {}
    for key, item in node["env"].items():
        value = expanded(item, values)
        step_env[key] = values["env." + key] = value
    deadline = time.monotonic() + node["timeout"] * 60
    failed, artifacts, statuses = False, {}, []
    prepended = []
    with (out / "worker.log").open("xb") as log:
        for step in node["steps"]:
            name = step.get("name", step.get("uses", step.get("run", "").splitlines()[0][:80] if step.get("run") else "run"))
            name = expanded(name, values)
            previous = fields_file(files["env"])
            values.update({"env." + key: value for key, value in previous.items()})
            terms = condition(step.get("if"), name, step=True, needs=need_status, matrix=node["matrix"])
            if not applies(terms, values, {}, failed=failed):
                statuses.append({"step": name, "status": "skipped"})
                continue
            log.write(f"\n##[step] {name}\n".encode())
            log.flush()
            lookup = dict(values)
            overrides = {key: expanded(val, values) for key, val in step.get("env", {}).items()}
            local = {**env, **step_env, **previous, **overrides, "GITHUB_OUTPUT": str(files["output"])}
            local["PATH"] = ":".join([*prepended, local["PATH"]])
            files["path"].write_text("")
            files["output"].write_text("")
            errors = []
            duration = min(1800, deadline - time.monotonic(), step.get("timeout-minutes", 360) * 60)
            try:
                if "uses" in step:
                    options = {k: expanded(v, lookup) for k, v in step.get("with", {}).items()}
                    run_action(step["uses"], options, source, env, local, cwd, out, runner_temp, artifacts,
                               lambda argv: process(argv, duration, cwd=cwd, env=local, log=log))
                else:
                    relative = expanded(step.get("working-directory", node["defaults"].get("working-directory", ".")), lookup)
                    directory = (cwd / relative).resolve()
                    if not directory.is_relative_to(cwd):
                        raise Refused("WORKER_DIRECTORY_OUTSIDE_SOURCE")
                    script = expanded(step["run"], lookup, shell=True)
                    process(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], duration,
                            cwd=directory, env=local, log=log)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                errors.append(str(error))
            try:
                path = command_lines(files["path"])
                if any("\0" in entry for entry in path):
                    raise Refused("WORKER_STEP_FILE_INVALID")
                prepended = list(dict.fromkeys(entry for entry in [*reversed(path), *prepended] if entry))
            except (OSError, ValueError) as error:
                errors.append(str(error))
            try:
                step_outputs = fields_file(files["output"])
                if "id" in step:
                    for key, value in step_outputs.items():
                        values[f'steps.{step["id"]}.outputs.{key}'] = value
            except (OSError, ValueError) as error:
                errors.append(str(error))
            if errors:
                failed = True
                statuses.append({"step": name, "status": "fail"})
                log.write(f"##[step-end] fail {name}: {' / '.join(errors)}\n".encode())
            else:
                statuses.append({"step": name, "status": "pass"})
                log.write(f"##[step-end] ok {name}\n".encode())
            log.flush()
    outputs = {key: expanded(val, values) for key, val in node["outputs"].items()}
    row = {"job": node["id"], "status": "fail" if failed else "pass", "steps": statuses,
           "outputs": outputs, "artifacts": artifacts}
    raw = canonical(row)
    if len(raw) > CONTROL_LIMIT or len(canonical(outputs)) > OUTPUT_LIMIT:
        raise Refused("WORKER_RESULT_LIMIT")
    with (out / "result.json").open("xb") as stream:
        stream.write(raw)
    return row


def main():
    spec, cwd, out, temp = map(Path, sys.argv[1:])
    with spec.open("rb") as stream:
        raw = stream.read(CONTROL_LIMIT + 1)
    if len(raw) > CONTROL_LIMIT:
        raise Refused("WORKER_SPEC_LIMIT")
    return 0 if run(json.loads(raw), cwd.resolve(), out, temp, environment=dict(os.environ))["status"] == "pass" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Refused, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(125)
