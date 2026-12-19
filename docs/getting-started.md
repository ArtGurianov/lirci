# Get started on Apple Silicon

Start from the demo checkout in the [README quickstart](../README.md#run-the-synthetic-demo). Homebrew installs Git and Lima with `lirci`. You also need GnuPG to verify the Ubuntu image. Keep a dedicated Lima home at `~/.local-ci-runner-lima`. The shipped templates use plain mode, disable host mounts and SSH agent forwarding, and install rootful Docker inside the guest. They require Lima 2.3 or later to block guest access to the Mac's loopback services. [Lima network configuration](https://lima-vm.io/docs/config/network/user/)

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

Return to [run the workflow and inspect the receipt](../README.md#run-the-workflow-and-inspect-the-receipt). If `lirci doctor` refuses the VM, check the dedicated profile and provisioning before running any jobs. On an existing dedicated instance, apply `networkOpts.hostLoopback: false` while the VM is stopped, then restart it and check that `lirci doctor --json` reports `"host_loopback": false`. Use a fresh run after changing the VM profile.

To keep multiple projects in separate VMs, use a distinct private directory per project. Set `LIMA_HOME` to that directory when provisioning its `local-ci-v01` instance with Lima. Pass the same absolute path to LIRCI before the subcommand, for example `lirci --lima-home "$dedicated_lima_dir" doctor --json`. Keep using that path for runs and resume. Each directory has its own lock, runtime recovery state, and guest Docker daemon.

## Use the Rosetta profile for AMD64 jobs

On Apple Silicon with Rosetta installed, use `vm/lima-rosetta.yaml.in` in the same setup procedure for a dedicated instance. Keep the verified Ubuntu image path and digest. The template opts in to Apple's VZ translation runtime, mounts it read-only at `/mnt/lima-rosetta`, and registers its AMD64 interpreter in the guest. The standard template uses QEMU and accepts no host shares. [Lima Rosetta documentation](https://lima-vm.io/docs/config/multi-arch/#rosetta-intel-containers-on-arm-vm-on-arm-host)

Run `lirci doctor` before executing jobs. The Rosetta profile requires the exact read-only runtime mount and records the translator SHA-256 in the backend fingerprint. Use a fresh run when switching profiles.

## Resume an expected failure

From the demo checkout with the dedicated VM running, use the commands below to trigger a synthetic failure and resume on the same commit.

```sh
(
set -eu
export LIMA_HOME="$HOME/.local-ci-runner-lima"
sha=$(git rev-parse HEAD)
mkdir -p -m 700 .local-ci
receipt_root=$(mktemp -d .local-ci/resume.XXXXXX)
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n mkdir -p /var/lib/local-ci-demo
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n touch /var/lib/local-ci-demo/fail-on-purpose
run_exit=0
lirci run --repo . --sha "$sha" --workflow demo/workflow.yml \
  --out "$receipt_root/first" --trusted-code --parallel 2 || run_exit=$?
limactl shell --workdir=/tmp local-ci-v01 -- sudo -n rm /var/lib/local-ci-demo/fail-on-purpose
test "$run_exit" -eq 1
lirci resume --repo . --sha "$sha" --workflow demo/workflow.yml \
  --receipt "$receipt_root/first" --out "$receipt_root/resumed" --trusted-code --parallel 2
lirci inspect --repo . --sha "$sha" --workflow demo/workflow.yml \
  --receipt "$receipt_root/resumed" --json
printf 'Receipt directories: %s\n' "$receipt_root"
)
```

The first run should exit 1 because only `smoke` fails with code 42. The resumed run should exit 0. Four jobs should be reused and only `smoke` should rerun.
