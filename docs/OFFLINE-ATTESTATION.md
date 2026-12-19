# Offline fresh-run policy

This page describes schema 1. See [attested resume](ATTESTED-RESUME.md) for schema 2.

Use `lirci attest run` and `lirci attest verify` for one trusted operator, one repository and one target branch per policy. The verifier emits a local eligibility decision without provider credentials. See the [trust model](adr/001-offline-attestation.md) and [advisory publication guide](ADVISORY-PUBLISH.md).

## Prepare trusted inputs

Create private directories outside the candidate checkout. Keep policy and candidate files at mode 0600. The state directory contains the local SQLite intent ledger and fresh receipts.

```sh
umask 077
control=$(mktemp -d)
mkdir -m 700 "$control/state"
```

The policy uses strict JSON with unique keys. Replace the illustrative values before use.

```json
{
  "schema": 1,
  "repository": {"provider": "github", "id": 123456789, "target_branch": "main"},
  "workflow": {
    "path": "demo/workflow.yml",
    "sha256": "<approved workflow SHA-256>",
    "plan_sha256": "<approved normalized plan SHA-256>"
  },
  "execution": {
    "runner_sha256": "<approved runner SHA-256>",
    "backend_sha256": "<approved runtime SHA-256>"
  },
  "required_jobs": ["lint", "postgres", "image--core", "image--extra", "smoke"],
  "protected_paths": {
    "demo/smoke.sh": "<approved script SHA-256>",
    "demo/images.lock": "<approved image lock SHA-256>",
    "demo/Dockerfile": "<approved Dockerfile SHA-256>"
  },
  "max_age_seconds": 900
}
```

Record the workflow, normalized plan and runner digests from `lirci plan` on a reviewed reference. Record the runtime fingerprint from `lirci doctor --json` on the approved dedicated VM. Approve protected-file digests from reviewed content as delivered in the Git archive. Include the scripts and configuration that define what a successful test means. Review changes that can affect check semantics through other dependencies.

The operator supplies the provider identity and a current candidate snapshot. Save it as `candidate.json` with integer `observed_at` in UTC Unix seconds. Refresh it from the trusted source before verification when necessary.

```json
{
  "schema": 1,
  "repository_id": 123456789,
  "target_branch": "main",
  "pull_request": 42,
  "head_sha": "<40 lowercase hexadecimal characters>",
  "base_sha": "<40 lowercase hexadecimal characters>",
  "observed_at": 1800000000
}
```

Use the full observed base SHA. It must be an ancestor of the head. The operator selects a local checkout of the identified repository containing both commits. For a synthetic pilot, use a throwaway repo and operator-generated snapshot.

## Run and verify

```sh
lirci attest run --repo "$candidate_repo" --policy "$control/policy.json" \
  --candidate "$control/candidate.json" --state "$control/state" --trusted-code

lirci attest verify --repo "$candidate_repo" --policy "$control/policy.json" \
  --candidate "$control/candidate.json" --state "$control/state" --request "$request_id"
```

Use the `request_id` returned by `run`. Exit 0 from `verify` issues one `eligible` decision. A complete run with failed jobs produces a `refused` decision and exit 1. Unsealed, stale, superseded or incompatible inputs return exit 2 with the reason on stderr. A newer authorized attempt for the same repository and pull request supersedes the older attempt even if the new attempt fails. The controller checks again as it records a decision. A repeated verification of an already decided request returns a replay refusal.

Keep the same state directory for successive attempts in the pilot. At most one decision is issued per request in that ledger. Preserve the ledger alongside the receipts for review.
