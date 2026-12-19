# Publish advisory results

LIRCI publishes `LIRCI advisory (optional)` on the checked commit of a same-repository GitHub pull request. Publication uses an offline policy decision from a fresh run or [attested resume](ATTESTED-RESUME.md). GitHub App Checks work on GitHub Free. Publication is advisory. Required merge-gate enforcement remains experimental. [GitHub Checks API](https://docs.github.com/en/rest/checks/runs#create-a-check-run) · [Integration capabilities](adr/002-provider-capabilities.md)

## Set up the GitHub publisher

1. Register a GitHub App with **Checks write**, **Pull requests read**, and **Contents read**. GitHub includes **Metadata read**. Install it only on the chosen repository. No webhooks or branch administration permissions are required. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
2. Store its private key outside the checkout and Lima VM in a mode-0700 directory. Keep the key and publisher configuration at mode 0600. The installed command mints a short-lived installation token scoped to the selected repository.
3. Use a fresh policy for the installed LIRCI version. Complete [offline policy verification](OFFLINE-ATTESTATION.md) and keep the request ID. The operator supplies a recent candidate snapshot. Get the exact SHA from both current branch refs when creating it.

Save a publisher config as JSON. Substitute the actual App ID, installation ID, repository ID, name, target branch and the `policy_sha256` returned by `lirci attest verify`. Use `"public"` explicitly for a public repository. Private visibility is the default.

```json
{
  "schema": 1,
  "app_id": 123,
  "installation_id": 456,
  "repository": "owner/repository",
  "repository_id": 789,
  "repository_visibility": "private",
  "target_branch": "main",
  "policy_sha256": "<approved policy SHA-256>"
}
```

## Publish and retry

```sh
lirci publish-check --config "$operator/publisher.json" --key "$operator/app.pem" \
  --state "$controller_state" --request "$request_id"
```

An eligible decision produces `success`. A complete failed run with a verified refusal produces `failure`. The output includes the conclusion and check run ID. The command refuses stale or superseded decisions and verifies the current head and base before delivery. Logs stay in the local receipt.

For retry, use the same request ID and state directory. A lost response after creation can be reconciled to a unique matching check. If GitHub cannot confirm a unique check, LIRCI leaves delivery unresolved and refuses a second create. Start a fresh authorized run after investigating an unresolved request. Requests already associated with the private beta check stay with that check. Use a new authorized attempt for the advisory context.

## GitLab.com and Bitbucket Cloud

Use an attested-resume schema 2 policy with `repository.provider` set to
`gitlab` or `bitbucket`. The candidate keeps schema 1 and adds the same
`provider` field. Set `repository_id` to the numeric GitLab project ID or
the brace-delimited lowercase Bitbucket repository UUID. Observe both current
branch tips. Use same-repository requests in a private repository.

Run and verify the attestation, then pass the same state and request to
`publish-check`. For these providers `--key` reads a mode-0600 token file in a
private directory. Keep credentials outside the candidate checkout.

The publisher configuration uses schema 1 with `provider`, `repository_id`,
`target_branch` and `policy_sha256`. GitLab also requires the numeric
`pipeline_id` of an existing external pipeline for this exact source ref and
SHA, plus the numeric `actor_id` of the publishing account. Bitbucket instead
requires `repository` in `workspace/slug` form. Use credentials restricted to
the intended repository. No branch protection or merge settings are changed.

The publisher uses a stable status name or key per request. A confirmed retry
returns the existing status. A lost or ambiguous response is reconciled by
reading the expected status. If it is absent or mismatched, delivery stops
with the original creation intent preserved. Bitbucket build-status responses
do not establish the identity of the original author independently of the
operator-owned delivery ledger and repository token.
