# LIRCI v0.8.0

Batch Review runs one local diagnostic workflow for an integration PR assembled from several trusted GitHub pull requests. The receipt belongs to the exact integration commit and base.

- **`lirci batch plan`** builds or rechecks a manifest for an existing integration PR. It verifies the repository ID, ordered member PRs, branch tips, source ranges, and how each member maps to the candidate. A matching final tree alone cannot account for changes in intermediate history.
- **`lirci batch review`** rechecks the manifest, runs the regular compatibility workflow on the integration head, and checks GitHub again when the run finishes. The report links the manifest to the diagnostic receipt, records whether the checked snapshot is still current, and lists the member SHAs covered by the combined run.
- **Stacked PRs** can preserve their original commits and parent relationships. The explicit `--squash-last` mode accepts one final commit for the last PR of an already based stack when the new commit has the exact preceding PR head as its parent and the same tree as the last source PR. The manifest retains the original history alongside the candidate mapping.
- **Trust and upgrade**. Batch Review requires trusted code, Git 2.43 or later, and an authenticated GitHub CLI with read access to the repository. Batch Review is diagnostic and leaves Attest and status publication under the existing policy. The runner digest changes in this release. Update pinned runner digests when qualifying project launchers for v0.8.0 and start a fresh run after upgrading.

See the [Batch Review guide](https://github.com/ArtGurianov/lirci/blob/v0.8.0/docs/BATCH-REVIEW.md) for setup, supported history shapes, and checkpoint recovery.

## Install

```sh
brew tap artgurianov/tap
brew trust --formula artgurianov/tap/lirci
brew install artgurianov/tap/lirci
lirci --version
```

For an existing installation, run `brew upgrade artgurianov/tap/lirci`.

## Release assets

- [Wheel](https://github.com/ArtGurianov/lirci/releases/download/v0.8.0/lirci-0.8.0-py3-none-any.whl)
- [Source archive](https://github.com/ArtGurianov/lirci/releases/download/v0.8.0/lirci-0.8.0.tar.gz)
- [Release notes](https://github.com/ArtGurianov/lirci/releases/download/v0.8.0/RELEASE-NOTES.md)
- [SHA256SUMS](https://github.com/ArtGurianov/lirci/releases/download/v0.8.0/SHA256SUMS)
