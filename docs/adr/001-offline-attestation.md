# ADR 001 · Trusted operator policy evaluation

Applies to fresh-run policy evaluation in v0.2.

## Decision

Keep one repository and one package. The existing runner creates execution receipts, the existing receipt verifier checks evidence, the policy module compares an execution with approved inputs, and the controller records one eligibility decision per authorized attempt. Publication is a separate boundary.

The trusted operator controls the local host, dedicated VM, verified checkout, candidate snapshots, policy, intent ledger and clock. The operator reviews all code allowed to run. The controller has no platform credentials. It accepts candidate metadata supplied by the operator and validates the Git objects and base ancestry locally. It cannot independently establish provider identity or remote freshness offline.

The controller issues a RunIntent before starting a fresh execution. An intent binds repository ID, target branch, pull request, head and base, policy digest, a unique request ID, a unique attempt ID and an expiration. The policy constrains workflow path and bytes, exact plan, runner, approved runtime fingerprint, required jobs and protected files in the delivered snapshot. Execution binds the observed runtime through the existing VM lease. Evaluation checks the recorded runtime against the expected runtime and the sealed receipt identity. The runtime fingerprint depends on the admitted VM and changes when that identity changes.

Intent issuance, sealing and decision recording use transactions in one private SQLite ledger. The most recent authorized intent per repository and pull request governs evaluation. Evidence is verified again at decision time, and the controller checks that the policy and candidate context still match before it records the decision. An interrupted or invalid execution leaves an unsealed intent. An eligible decision requires a complete fresh run and success for every planned job. Scope decision claims to repository, branch, candidate, policy and execution identity, with the receipt digest and fresh-attempt provenance.

## Limits

Local filesystem permissions and receipt hashes protect against accidental mixing and modification of evidence. A trusted operator who controls the runner, clock, VM or ledger can fabricate evidence, and restoring an older ledger can reopen an already consumed intent. The beta publisher must maintain its own durable freshness and delivery state. A second controller with separate state has its own replay boundary.

The verifier refuses evidence containing any reused job. A future attested resume design must identify and validate the source evidence of every reused job under a compatible policy and execution identity. v0.2 retains local diagnostic resume.

Eligibility is a local unsigned claim. The advisory publisher reads it from the trusted operator's private controller ledger. Independently verified execution and untrusted workload isolation are outside this model.
