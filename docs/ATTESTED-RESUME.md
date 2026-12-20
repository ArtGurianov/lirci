# Attested resume

Use attested resume for a reviewed workflow on a dedicated Lima VM under a trusted operator. It extends [offline attestation](OFFLINE-ATTESTATION.md) with sealed job evidence and an explicit parent. Schema 1 policies still authorize fresh runs. Existing diagnostic receipts and schema 1 attestations cannot serve as parents. Checks from the advisory publisher remain optional.

## Policy and input review

Set `schema` to `2` in the policy document and add this object. The remaining fields keep their schema 1 meanings.

```json
{
  "max_depth": 3,
  "max_bytes": 16777216,
  "max_job_age_seconds": 900,
  "inputs": {
    "lint": [],
    "postgres": ["demo/images.lock"],
    "image--core": ["demo/images.lock"],
    "image--extra": ["demo/images.lock"]
  }
}
```

`max_depth` bounds parent edges from the new receipt (1–16). `max_bytes` bounds canonical receipt bytes plus distinct referenced logs across the entire chain (up to 64 MiB). `max_job_age_seconds` bounds the age of original successful execution evidence (up to 86,400 seconds), independently of the current RunIntent lifetime.

Every `inputs` path must appear in `protected_paths`. Review the pinned content and workflow before admitting a job. An empty list asserts that the job has no external inputs. Omit jobs with unverified external inputs, including mutable image tags and shared service state. Their dependents run again even if their own inputs are admitted. The demo omits `smoke` because its operator-controlled guest flag is mutable.

## Preflight before running or resuming

Run a read-only preflight check before starting a long attested attempt:

```sh
lirci attest preflight \
  --repo . \
  --policy /path/to/policy.json \
  --candidate /path/to/candidate.json \
  --state /path/to/state \
  [--parent SHA256] [--offline]
```

`attest preflight` is **advisory only** (`"advisory_only": true`): it is a point-in-time forecast, not authorization for a subsequent run. It never allocates a RunIntent, never writes to `intents.sqlite3` (opened read-only with `PRAGMA query_only = ON` on LIRCI's rollback-journal ledger), and never closes the VM's resume generation. It validates the candidate (`head_sha`, `base_sha`, staleness), workflow plan, protected paths, and live Lima VM state (`amd64_binfmt`, `host_loopback`, `backend_sha256`, and recovery generation unless `--offline` is passed). It also warns if the adapter declares reusable jobs that are missing from `resume.inputs` (`EMPTY_RESUME_INPUTS` or `PARTIAL_RESUME_INPUTS`), and when `--parent SHA256` is supplied it reports the exact `reusable_jobs` and `execute_jobs` before you commit to a run. Exit code `0` means `ready: true`; exit code `1` reports blockers in JSON.

## Run, resume and verify

Pass `--repo`, `--policy`, `--candidate` and `--state` to each `attest` command. Use the same state directory for the original run and subsequent resumes. It must be private and outside the candidate repository. Refresh the trusted candidate observation as needed while preserving the original head and base.

1. Run `lirci attest run --trusted-code` with the common arguments. A complete test failure produces a sealed receipt and exits 1. An interrupted or incomplete execution produces no seal.
2. Use the exact `receipt_sha256` from that result with `lirci attest resume --trusted-code --parent SHA256`. The controller allocates a new request and attempt. It reads the eligible subset of the explicit parent in dependency order. A missing, incompatible or corrupt chain refuses the attempt. For a fresh attempt, use `attest run`.
3. Run `lirci attest verify --request REQUEST` on the new request. Only the latest authorized attempt can issue a decision, and only a fully successful verified attempt is eligible. `lirci attest evidence --request REQUEST` reopens the chain and displays the receipt and each job's original result digest and completion time, including on superseded requests with live evidence.
4. Optionally publish through the [advisory publisher](ADVISORY-PUBLISH.md). It reopens schema 2 provenance and rechecks age before a write, along with current head, base and policy. A separate publisher needs an authenticated handoff from the trusted controller. Copying an output JSON alone supplies no publication authority.

## Storage and recovery

The operator-owned SQLite ledger atomically stores canonical receipt bytes, content-addressed logs and the seal binding request, attempt, receipt digest and seal time. SHA-256 covers exact ASCII-escaped UTF-8 JSON with sorted object keys, no insignificant whitespace and finite numbers. Content addresses help identify and validate evidence within the operator trust boundary. Keep the state directory and its logs private. Do not copy it into a project checkout or pass it into the guest.

The controller binds reusable evidence to a recovery generation based on the dedicated instance's host disk identity, live boot ID and verified runtime. It closes the generation durably before workload execution, and confirms the same runtime before sealing. If execution or recovery is uncertain, [recreate and requalify the dedicated VM](TRUST.md#interrupted-vm-recovery). A fresh boot after a clean stop also starts a new attested reuse generation. A fresh authorized run establishes evidence for the new generation. Trusted rootful workloads control their guest. Policy and provenance do not establish deterministic external inputs or permit untrusted PR execution.

## Reviewed project workflows

A schema 2 policy can select a reviewed launcher and workflow adapter. The controller binds the compiled workflow plan to the authorization and seals job outputs and artifacts. See [policy setup for reviewed workflows](COMPAT-WORKFLOWS.md#attest-a-reviewed-workflow).
