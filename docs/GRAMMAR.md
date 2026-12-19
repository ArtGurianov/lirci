# Supported workflow grammar

This is a manual execution mode, not a local clone of GitHub-hosted runners.

| Scope | Supported |
| --- | --- |
| Root | optional `name`; optional `on` containing a bare `push`, `pull_request`, or `workflow_dispatch` scalar/list (descriptive only); literal `env`; required `jobs` |
| Jobs | literal `runs-on: ubuntu-latest`; optional `name`, `env`, `needs` string/list, `timeout-minutes` 1–60 (default 10), [`container` and `services`](TEST-SERVICES.md); required `steps` |
| Strategy | one matrix axis; explicit `fail-fast: false`; 1–8 distinct shell-safe strings; downstream `needs` depends on all expanded variants |
| Steps | optionless `uses: actions/checkout@v4` as first step only, mapped to pre-materialized exact Git archive; otherwise a Bash `run` with optional `name`, `env`, `shell: bash` |
| Expressions | only `${{ matrix.<axis> }}` in step names, shell and job/step environment; values are restricted to lowercase letters, digits, underscores and hyphens, beginning alphanumeric |
| Runtime | one clean guest workspace or optional job container per case; Bash `-eo pipefail` per step; job dependency failures block descendants; 1, 2 or 4 slots; ARM64 Ubuntu guest |

The planner rejects additional keys, triggers with filters, branches, expressions outside the listed context, aliases/anchors, tagged YAML, duplicate keys, cyclic/unknown needs, arbitrary actions and workflow-call, outputs, artifacts, permissions, metadata tokens, concurrency and conditionals. Container configuration supports only the test service subset documented above. Matrix size, job/step count, command size and inputs are bounded. Environment values must be nonempty quoted strings when YAML would otherwise parse a number/boolean; runner/environment injection keys are reserved. State shared between jobs and untrusted steps are outside the contract.

Git export semantics apply: committed dirty-worktree changes are not consumed; there is no `.git` metadata in the guest, remote fetch, LFS materialization or submodule checkout. `export-ignore`/`export-subst` can shape the archive; the exact workflow is independently checked byte-for-byte against its committed blob. The source archive bytes are hashed and intentionally bound into reuse.

Workflows that use unsupported features require a compatible adapter. Document how it handles job outputs, conditionals, services, artifacts and failure behavior before using its results for a project decision.
