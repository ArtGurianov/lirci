# Get started on Apple Silicon

Start from the demo checkout in the [README quickstart](../README.md#run-the-synthetic-demo). Homebrew installs Git and Lima with `lirci`. You also need GnuPG to verify the Ubuntu image. Keep a dedicated Lima home at `~/.local-ci-runner-lima`. The shipped templates use plain mode, disable host mounts and SSH agent forwarding, and install rootful Docker inside the guest. They require Lima 2.3 or later to block guest access to the Mac's loopback services. [Lima network configuration](https://lima-vm.io/docs/config/network/user/)

## Verify and pin Ubuntu

Choose a versioned Ubuntu 24.04 ARM64 cloud image under releases/noble. Obtain its SHA256SUMS and detached signature from the same directory. Check the Ubuntu Cloud Image Builder signing key against Canonical's documentation and verify the signature before copying the image digest into the VM template. [Canonical image verification](https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/)

Use the versioned relative image path and exact 64-character SHA-256 from the signed manifest. Lima checks the image against this digest during download.

### Guided setup with `lirci vm init`

After obtaining `SHA256SUMS` and its detached signature `SHA256SUMS.gpg` from Canonical, let `lirci vm init` verify the GPG signature against Canonical's pinned Ubuntu Cloud Image Builder fingerprint (`--verify-gpg` + `--gpg-fingerprint`, optionally with an isolated `--gpg-keyring`), extract the ARM64 image digest from the verified bytes, render and validate the template against LIRCI's strict VM profile checks, create `~/.local-ci-runner-lima` (`0700`), write `local-ci-v01.yaml` (`0600`), and optionally start the VM:

```sh
lirci vm init \
  --profile rosetta \
  --from-ubuntu-sums /path/to/SHA256SUMS \
  --verify-gpg /path/to/SHA256SUMS.gpg \
  --gpg-fingerprint <CANONICAL_40_HEX_FINGERPRINT> \
  --release-dir releases/noble/release-YYYYMMDD \
  --start
```

`--verify-gpg` requires `--gpg-fingerprint` (and accepts `--gpg-keyring` to verify against an isolated keyring with `--no-default-keyring --no-options --no-auto-key-retrieve`) and refuses to proceed if the signature or signer fingerprint does not match. `lirci vm init` refuses to overwrite an existing `--lima-home` (`VM_HOME_EXISTS`), so existing project VMs cannot be modified accidentally. Use `--profile standard` instead of `rosetta` for QEMU-only emulation, or pass `--image-path` and `--image-sha256` directly after manual verification. Add `--dry-run` to preview and validate the rendered YAML without writing files. Check VM configuration and readiness at any time with:

```sh
lirci vm status
lirci doctor --json
```

### Manual template setup

If you prefer rendering the template manually, fill `image_path` and `image_sha256` after GPG verification:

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

Return to [run the workflow and inspect the receipt](../README.md#run-the-workflow-and-inspect-the-receipt). If `lirci doctor` refuses the VM, check the dedicated profile and provisioning before running any jobs. On an existing dedicated instance, apply `networkOpts.hostLoopback: false` while the VM is stopped, then restart it and check that `lirci doctor --json` reports `"host_loopback": false` and `"amd64_binfmt": "rosetta"` (or `"qemu"` for the standard profile). Use a fresh run after changing the VM profile.

To keep multiple projects in separate VMs, use a distinct private directory per project. Pass `--lima-home "$dedicated_lima_dir"` before `vm init`, `vm status`, `doctor`, `run`, or `resume`. Each directory has its own lock, runtime recovery state, and guest Docker daemon.

## Use the Rosetta profile for AMD64 jobs

On Apple Silicon with Rosetta installed, pass `--profile rosetta` to `lirci vm init` (or render `vm/lima-rosetta.yaml.in` manually). Keep the verified Ubuntu image path and digest. The template opts in to Apple's VZ translation runtime, persists the read-only `/mnt/lima-rosetta` virtiofs mount in `/etc/fstab` and the x86-64 ELF handler in `/etc/binfmt.d/rosetta.conf` so registration survives VM reboots, and disables competing `qemu-x86_64` binfmt handlers. The standard template uses QEMU and accepts no host shares. [Lima Rosetta documentation](https://lima-vm.io/docs/config/multi-arch/#rosetta-intel-containers-on-arm-vm-on-arm-host)

Run `lirci doctor --json` before executing jobs. The Rosetta profile requires the exact read-only runtime mount, verifies that the Rosetta binfmt handler is enabled (reporting `LIMA_ROSETTA_BINFMT_DISABLED` if a reboot or older template dropped registration), and records the translator SHA-256 in the backend fingerprint. Use a fresh run when switching profiles.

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
