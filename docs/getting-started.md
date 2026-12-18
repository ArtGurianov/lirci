# Get started on Apple Silicon

Use a native ARM64 shell, Python 3.11 or later, Git, Lima 2.x and GnuPG. Keep a dedicated Lima home at ~/.local-ci-runner-lima. The shipped template uses plain mode, disables host mounts and SSH agent forwarding, and installs rootful Docker inside the guest.

## Verify and pin Ubuntu

Choose a versioned Ubuntu 24.04 ARM64 cloud image under releases/noble. Obtain its SHA256SUMS and detached signature from the same directory. Check the Ubuntu Cloud Image Builder signing key against Canonical's documentation and verify the signature before copying the image digest into the VM template. [Canonical image verification](https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/)

Use the versioned relative image path and exact 64-character SHA-256 from the signed manifest. Lima checks the image against this digest during download. The following example uses shell variables you fill after verification.

```sh
(
set -eu
umask 077
: "${image_path:?Set the versioned ARM64 image path}"
: "${image_sha256:?Set the verified SHA-256}"
export LIMA_HOME="$HOME/.local-ci-runner-lima"
test ! -e "$LIMA_HOME"
test ! -L "$LIMA_HOME"
mkdir -m 700 "$LIMA_HOME"
sed -e "s|@IMMUTABLE_IMAGE_PATH@|$image_path|" \
    -e "s|@IMAGE_SHA256@|$image_sha256|" \
    vm/lima.yaml.in > "$LIMA_HOME/local-ci-v01.yaml"
limactl start --name=local-ci-v01 --tty=false "$LIMA_HOME/local-ci-v01.yaml"
)
```

From the source checkout, install the CLI and run doctor as described in the [README](../README.md#run-the-synthetic-demo). Stop at a doctor refusal and check the dedicated profile and provisioning.

## Resume an expected failure

Use a new output directory for each command. For this demonstration, set the synthetic flag in the dedicated VM before running the demo. The first run should exit 1 because only smoke fails with code 42.

```sh
export LIMA_HOME="$HOME/.local-ci-runner-lima"
sha=$(git rev-parse HEAD)
mkdir -p -m 700 .local-ci
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n mkdir -p /var/lib/local-ci-demo
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n touch /var/lib/local-ci-demo/fail-on-purpose
.venv/bin/local-ci-runner run --repo . --sha "$sha" --workflow demo/workflow.yml \
  --out .local-ci/expected-failure --trusted-code --parallel 2
```

Remove the flag, then resume on the same commit and with the same VM.

```sh
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n rm /var/lib/local-ci-demo/fail-on-purpose
.venv/bin/local-ci-runner resume --repo . --sha "$sha" --workflow demo/workflow.yml \
  --receipt .local-ci/expected-failure --out .local-ci/resumed --trusted-code --parallel 2
.venv/bin/local-ci-runner inspect --repo . --sha "$sha" --workflow demo/workflow.yml \
  --receipt .local-ci/resumed --json
```

The resumed run should exit 0. Four jobs should be reused and only smoke should rerun.
