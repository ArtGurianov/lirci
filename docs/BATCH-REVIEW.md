# Batch Review

Use Batch Review to check a single integration PR that combines two or more trusted PRs. The diagnostic receipt belongs to the integration head and its exact base. The report lists each member's observed head and records that it received no standalone test result.

## Plan an existing integration PR

Use Git 2.43 or newer, an authenticated GitHub CLI with read access to the repository, and a local checkout with the complete Git history for the selected refs. Prepare an open same-repository integration PR. Preserve one rebased commit for every source commit in the stated PR order. Its head must be distinct from all member heads. If the combined branch already ends at a member's exact head, add one empty commit to the integration branch before taking the snapshot.

Run the commands from a trusted checkout. Keep the manifest and receipt directories outside the project. Substitute the repository and PR numbers in the commands below.

```sh
umask 077
batch_dir=$(mktemp -d)
lirci batch plan --repo . --github-repo owner/project --integration-pr 42 \
  --pr 17 --pr 23 > "$batch_dir/batch.json"
lirci batch plan --repo . --batch-file "$batch_dir/batch.json"
```

The planner reads open PRs and branch tips from GitHub.com and repeats the read after verification. It records the repository ID, exact base and head for each PR, source ranges, and the original commit, rebased commit and tree for every step. Replaying into a temporary object store checks each tree without changing the local refs, index or working tree.

Each member must target the integration base branch or an earlier member's branch. Replayed histories have a unique merge base, linear commits and no duplicate source commits. A stack already rooted on the current target can also keep its existing merge commits. For this case, each PR must be based on the exact preceding PR head, and the integration head must be a single empty child of the top PR. The manifest records every original parent in the preserved history. The planner accepts up to 12 members and 128 source commits.

To deliberately squash the last PR of an already based stack, pass `--squash-last` when generating the manifest. The integration head must then have the exact preceding PR head as its only parent, and its tree must equal the last PR's tree. The manifest records the original history and the new single commit. CI checks the resulting candidate history. Other squashes, conflict resolutions, dropped commits, and unaccounted integration changes are refused.

## Run a diagnostic review

```sh
lirci --lima-home "$lima_home" batch review --repo . --batch-file "$batch_dir/batch.json" \
  --launcher "$reviewed_launcher_sha" --manifest lirci.yml --trusted-code \
  --out "$batch_dir/receipt" > "$batch_dir/review.json"
```

Review the members, their dependencies and the entire integration diff before authorizing execution. Batch Review refuses changes to the chosen workflow, adapter or project manifest anywhere in the member or rebased histories, including changes reverted later in the batch. The project still owns its approval and migration-history requirements.

Batch Review runs the normal compatibility workflow on the integration head with the pinned base. Add `--job` to select job groups and their prerequisites. To retry using a compatible checkpoint, pass `--resume "$batch_dir/receipt"` and choose a new `--out` path. The ordinary diagnostic checkpoint rules apply.

`review.json` binds the manifest digest to the integration receipt and gives the diagnostic result and freshness separately. Exit code 0 means the selected workflow passed and the observed refs matched on the final read. Code 1 means the currently observed package failed. Code 2 means the plan was refused, execution was incomplete, or freshness could not be established. If refs moved during execution, the local receipt remains usable as a record of the tested snapshot.

## Share the result

Link the report from the integration PR and identify the tested member SHAs in any participant comments. Batch Review performs read-only provider requests. GitHub observations are point-in-time, so recheck the manifest and project approvals independently before landing the package. Run the existing full Attest on the integration PR if the project requires an attestation.
