# LIRCI v0.3.0

LIRCI v0.3 adds attested resume and Advisory publication to GitLab.com and Bitbucket Cloud alongside GitHub Checks.

- Attested resume starts a new authorized attempt from a selected sealed receipt. LIRCI verifies the provenance and age of reused results, including the original execution of each dependency. A job executes again when a dependency reruns or when its external inputs cannot be verified under the policy.
- GitLab.com Advisory publishes an external commit status into an explicitly selected external pipeline for the exact source SHA and ref. Bitbucket Cloud Advisory publishes a build status under a stable key. The publisher verifies the current candidate before sending a result and reconciles repeated delivery by reading the existing status.
- Local execution and diagnostic resume continue to work without a hosting account. Existing schema 1 policies still authorize fresh GitHub Advisory runs. Use a schema 2 policy for attested reuse or the new providers.
- Advisory publication is optional. Required merge-gate enforcement remains experimental. A provider can retain a successful check when its base branch advances on an unchanged head. See [the trust model](docs/TRUST.md) before relying on published results.

See the [Homebrew quickstart](README.md#install-with-homebrew), [attested resume guide](docs/ATTESTED-RESUME.md), and [publisher setup](docs/ADVISORY-PUBLISH.md).
