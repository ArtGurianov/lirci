# ADR 002 · Provider capabilities and free-tier compatibility

Accepted product requirement. LIRCI's local execution, receipts, offline policy evaluation, trusted-operator attestation and resumability must work without a paid third-party subscription. Advisory publication of GitHub Checks must work on GitHub Free, including eligible public and private repositories where the operator can install the App. A paid plan may be used to qualify provider-enforced merge gates on private repositories.

## Integration modes

| Mode | Scope | Paid plan |
|---|---|---|
| Local | Execution, diagnostic resume, local receipts and offline policy decisions | None |
| Publish (advisory) | Local capabilities plus GitHub App check publication | None on GitHub Free. App installation and scoped permissions are required. |
| Enforce (opt-in) | A provider rule makes the trusted App's check mandatory for merge | Depends on the provider, repository visibility, plan, branch rule and merge actor. |

Diagnostic resume is available in the local engine. The v0.2 attestation and publisher path accepts fresh evidence. Attested resume is planned for a later version. Enforce is outside the v0.2 public interface.

## GitHub compatibility

| Capability | Free, public | Free, private | Pro, private |
|---|---|---|---|
| Local execution, receipts and offline policy | Independent of plan | Independent of plan | Independent of plan |
| Advisory GitHub App Checks | Available with installation and permissions | Available with installation and permissions | Available with installation and permissions |
| Protected branches and branch rulesets | Available | Unavailable | Available |
| Provider-enforced required check | Supported when correctly configured | Unavailable | Supported when correctly configured |

The table describes product and platform capabilities. Qualification of merge enforcement depends on the exact branch rule, expected App, and merge actor. [GitHub Checks API](https://docs.github.com/en/rest/checks/runs#create-a-check-run) · [Branch protection availability](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) · [Ruleset availability](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)

## Capability reporting contract

Local checks, publication and enforcement have independent capability states. Keep an explicitly selected mode separate from detected capabilities. Configuring Enforce requires positive evidence for the target branch and expected App. If enforcement is unavailable or cannot be verified, refuse Enforce and preserve the operator's configured intent. An operator can explicitly choose advisory publication.

- `AVAILABLE` means the capability has been confirmed for the relevant scope. An enforcement report must identify its repository and branch and account for the configured App, check context and bypass behavior. Capability availability and qualification of exact-base behavior are separate facts.
- `UNAVAILABLE` means the provider explicitly rejected the feature on the current entitlement or an authorized read established that the required protection is absent.
- `UNKNOWN` means the evidence is insufficient. Missing permission, a generic `403` or `404`, an API error or an inconclusive response must not be interpreted as positive evidence. An explicit provider message about plan availability can establish `UNAVAILABLE`.

A future provider diagnostic can expose these states. Keep `lirci doctor` local and keep the App publisher free of Administration permissions. GitHub's branch-protection read endpoint requires Administration read, so accept enforcement evidence from the separate administrator workflow or report `UNKNOWN`. [GitHub branch-protection API permissions](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection)

## Release scope

v0.2 supports Local and advisory Publish. Provider-enforced merge gates require separate qualification on the intended plan and repository type.
