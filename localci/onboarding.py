"""Guided onboarding and status inspection for dedicated LIRCI Lima VMs."""
from __future__ import annotations

from importlib import resources as importlib_resources
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .backend import INSTANCE, LIMA_HOME, PATH, profile as validate_profile
from .model import HEX256, Refused, digest
from .receipt import private_dir, read_at

IMAGE_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}\.img$")
MEMORY_RE = re.compile(r"^[1-9][0-9]{0,2}GiB$")
DISK_RE = re.compile(r"^[1-9][0-9]{1,3}GiB$")
GPG_FPR_RE = re.compile(r"^[A-Fa-f0-9]{40}$")
UBUNTU_IMAGE_NAME = "ubuntu-24.04-server-cloudimg-arm64.img"
MAX_SUMS_BYTES = 1024 * 1024
MAX_SIG_BYTES = 64 * 1024
MAX_KEYRING_BYTES = 4 * 1024 * 1024


def add_arguments(parser):
    commands = parser.add_subparsers(dest="vm_action", required=True)
    status = commands.add_parser("status", help="inspect the dedicated Lima home and VM status without starting it")
    status.set_defaults(_dummy=False)

    init = commands.add_parser("init", help="render, validate, and optionally start a hardened dedicated Lima VM")
    init.add_argument("--profile", choices=("rosetta", "standard"), default="rosetta",
                      help="VM profile: rosetta (default, supports AMD64 builds) or standard (QEMU)")
    init.add_argument("--image-path", help="versioned Ubuntu cloud image path under cloud-images.ubuntu.com (e.g. releases/noble/release-YYYYMMDD/ubuntu-24.04-server-cloudimg-arm64.img)")
    init.add_argument("--image-sha256", help="64-hex SHA-256 of the verified Ubuntu ARM64 image")
    init.add_argument("--from-ubuntu-sums", type=Path, help="path to a locally verified Ubuntu SHA256SUMS file")
    init.add_argument("--verify-gpg", type=Path, help="optional detached GPG signature (SHA256SUMS.gpg) verified with gpg before reading --from-ubuntu-sums")
    init.add_argument("--gpg-fingerprint", help="40-hex trusted GPG key fingerprint required when using --verify-gpg")
    init.add_argument("--gpg-keyring", type=Path, help="optional isolated GPG keyring file passed with --no-default-keyring when using --verify-gpg")
    init.add_argument("--release-dir", help="release directory under cloud-images.ubuntu.com when using --from-ubuntu-sums (e.g. releases/noble/release-20260401)")
    init.add_argument("--cpus", type=int, default=4)
    init.add_argument("--memory", default="8GiB")
    init.add_argument("--disk", default="40GiB")
    init.add_argument("--template-dir", type=Path, help="optional directory containing lima.yaml.in and lima-rosetta.yaml.in")
    init.add_argument("--dry-run", action="store_true", help="validate inputs and print rendered config without writing files or starting VM")
    init.add_argument("--start", action="store_true", help="run limactl start after creating the private Lima directory and config")


def _resolve_lima_home(args) -> Path:
    home = getattr(args, "lima_home", None)
    if home is not None:
        if not home.is_absolute():
            raise Refused("LIMA_HOME_PATH: supply an absolute dedicated Lima directory")
        return home
    return Path.home() / LIMA_HOME


def _read_regular_file(path: Path, limit: int, code: str) -> bytes:
    """Open a regular non-symlink file once with O_NOFOLLOW/O_NONBLOCK and a strict size bound."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise Refused(code) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise Refused(code)
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > limit:
        raise Refused(code)
    return data


def parse_ubuntu_sha256sums_bytes(raw_bytes: bytes, release_dir: str, image_name: str = UBUNTU_IMAGE_NAME) -> tuple[str, str]:
    clean_dir = release_dir.strip("/")
    if not clean_dir or ".." in clean_dir.split("/") or not re.fullmatch(r"[A-Za-z0-9._/-]{1,160}", clean_dir):
        raise Refused("VM_RELEASE_DIR_INVALID")
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refused("VM_SHA256SUMS_INVALID") from error
    pattern = re.compile(rf"^([a-f0-9]{{64}})\s+\*?{re.escape(image_name)}$")
    matches = [m.group(1) for line in raw.splitlines() if (m := pattern.match(line.strip()))]
    if len(matches) != 1:
        raise Refused(f"VM_SHA256SUMS_ENTRY_NOT_FOUND: expected unique entry for {image_name}")
    return f"{clean_dir}/{image_name}", matches[0]


def parse_ubuntu_sha256sums(sums_path: Path, release_dir: str, image_name: str = UBUNTU_IMAGE_NAME) -> tuple[str, str]:
    raw_bytes = _read_regular_file(sums_path, MAX_SUMS_BYTES, "VM_SHA256SUMS_INVALID")
    return parse_ubuntu_sha256sums_bytes(raw_bytes, release_dir, image_name)


def verify_gpg_bytes(
    sums_bytes: bytes,
    sig_bytes: bytes,
    expected_fingerprint: str,
    *,
    keyring_bytes: bytes | None = None,
) -> str:
    """Verify detached GPG signature over exact in-memory bytes and enforce expected key fingerprint."""
    if not expected_fingerprint or not GPG_FPR_RE.fullmatch(expected_fingerprint):
        raise Refused("VM_GPG_FINGERPRINT_INVALID: supply a 40-character hex GPG key fingerprint")
    expected = expected_fingerprint.upper()
    gpg = shutil.which("gpg")
    if not gpg:
        raise Refused("VM_GPG_UNAVAILABLE: install GnuPG or verify SHA256SUMS manually before passing it")

    with tempfile.TemporaryDirectory(prefix="lirci-gpg-") as tmp:
        os.chmod(tmp, 0o700)
        tmp_root = Path(tmp)
        sums_file = tmp_root / "SHA256SUMS"
        sig_file = tmp_root / "SHA256SUMS.gpg"
        sums_file.write_bytes(sums_bytes)
        sig_file.write_bytes(sig_bytes)
        argv = [gpg, "--no-options", "--no-auto-key-retrieve", "--batch", "--status-fd", "1"]
        if keyring_bytes is not None:
            gpg_home = tmp_root / "gnupg"
            gpg_home.mkdir(mode=0o700)
            keyring_file = tmp_root / "trusted.gpg"
            keyring_file.write_bytes(keyring_bytes)
            argv += ["--homedir", str(gpg_home), "--no-default-keyring", "--keyring", str(keyring_file)]
        argv += ["--verify", "--", str(sig_file), str(sums_file)]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30)

    if proc.returncode != 0:
        raise Refused("VM_GPG_VERIFICATION_FAILED: detached signature did not verify against SHA256SUMS")

    has_goodsig = False
    matched_fpr = None
    for line in proc.stdout.splitlines():
        if line.startswith("[GNUPG:] GOODSIG "):
            has_goodsig = True
        elif line.startswith("[GNUPG:] VALIDSIG "):
            parts = line.split()
            # parts[2] is the signing (sub)key fingerprint; parts[11], if present, is the primary key fingerprint.
            candidates = []
            if len(parts) >= 3:
                candidates.append(parts[2].upper())
            if len(parts) >= 12:
                candidates.append(parts[11].upper())
            if expected in candidates:
                matched_fpr = expected
                break
    if not has_goodsig:
        raise Refused("VM_GPG_VERIFICATION_FAILED: gpg did not report GOODSIG")
    if matched_fpr is None:
        raise Refused("VM_GPG_FINGERPRINT_MISMATCH: signer fingerprint does not match --gpg-fingerprint")
    return matched_fpr


def verify_gpg_signature(
    sums_path: Path,
    sig_path: Path,
    expected_fingerprint: str,
    *,
    keyring_path: Path | None = None,
) -> tuple[str, bytes]:
    sums_bytes = _read_regular_file(sums_path, MAX_SUMS_BYTES, "VM_SHA256SUMS_INVALID")
    sig_bytes = _read_regular_file(sig_path, MAX_SIG_BYTES, "VM_GPG_SIGNATURE_INVALID")
    keyring_bytes = (
        _read_regular_file(keyring_path, MAX_KEYRING_BYTES, "VM_GPG_KEYRING_INVALID")
        if keyring_path is not None else None
    )
    fpr = verify_gpg_bytes(sums_bytes, sig_bytes, expected_fingerprint, keyring_bytes=keyring_bytes)
    return fpr, sums_bytes


def _load_template(profile_name: str, template_dir: Path | None = None) -> str:
    filename = "lima-rosetta.yaml.in" if profile_name == "rosetta" else "lima.yaml.in"
    if template_dir is not None:
        explicit = template_dir / filename
        if explicit.is_file():
            return explicit.read_text(encoding="utf-8")
        raise Refused(f"VM_TEMPLATE_NOT_FOUND: {explicit}")
    try:
        packaged = importlib_resources.files("localci.vm_templates").joinpath(filename)
        if packaged.is_file():
            return packaged.read_text(encoding="utf-8")
    except (ModuleNotFoundError, FileNotFoundError, OSError):
        pass
    pkg_root = Path(__file__).resolve().parents[1]
    for path in (
        pkg_root / "vm" / filename,
        Path(sys.prefix) / "share" / "lirci" / "vm" / filename,
        Path("/opt/homebrew/share/lirci/vm") / filename,
    ):
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise Refused(f"VM_TEMPLATE_NOT_FOUND: {filename}")


def render_template(*, profile_name: str, image_path: str, image_sha256: str,
                    cpus: int = 4, memory: str = "8GiB", disk: str = "40GiB",
                    template_dir: Path | None = None) -> bytes:
    if not IMAGE_PATH_RE.fullmatch(image_path) or ".." in image_path.split("/") or image_path.startswith("/"):
        raise Refused("VM_IMAGE_PATH_INVALID: supply a relative path under cloud-images.ubuntu.com")
    if not HEX256.fullmatch(image_sha256):
        raise Refused("VM_IMAGE_SHA256_INVALID: supply a 64-character lowercase SHA-256")
    if type(cpus) is not int or not 1 <= cpus <= 16:
        raise Refused("VM_CPUS_INVALID: choose 1 to 16 CPUs")
    if not MEMORY_RE.fullmatch(memory):
        raise Refused("VM_MEMORY_INVALID: expected e.g. 8GiB")
    if not DISK_RE.fullmatch(disk):
        raise Refused("VM_DISK_INVALID: expected e.g. 40GiB")

    template = _load_template(profile_name, template_dir)
    rendered = (
        template
        .replace("@IMMUTABLE_IMAGE_PATH@", image_path)
        .replace("@IMAGE_SHA256@", image_sha256)
        .replace("cpus: 4\n", f"cpus: {cpus}\n", 1)
        .replace('memory: "8GiB"\n', f'memory: "{memory}"\n', 1)
        .replace('disk: "40GiB"\n', f'disk: "{disk}"\n', 1)
    )
    data = rendered.encode("utf-8")
    validate_profile(data)
    return data


def vm_status(home: Path) -> dict:
    exists = os.path.lexists(home)
    is_symlink = home.is_symlink() if exists else False
    private_ok = False
    interrupted = False
    instance_exists = False
    config_valid = None
    profile_kind = None
    host_loopback = None
    config_error = None

    if exists and not is_symlink:
        try:
            with private_dir(home) as home_fd:
                private_ok = True
                try:
                    os.lstat("interrupted", dir_fd=home_fd)
                    interrupted = True
                except FileNotFoundError:
                    interrupted = False
                try:
                    inst_fd = os.open(INSTANCE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home_fd)
                except OSError:
                    instance_exists = False
                else:
                    try:
                        inst_stat = os.fstat(inst_fd)
                        instance_exists = inst_stat.st_uid == os.getuid()
                        if instance_exists:
                            try:
                                config_data = read_at(inst_fd, "lima.yaml", 32769)
                            except (FileNotFoundError, OSError):
                                config_data = None
                            if config_data is not None:
                                try:
                                    doc = validate_profile(config_data)
                                    config_valid = True
                                    profile_kind = "rosetta" if "rosetta" in doc else "standard"
                                    host_loopback = False if "networkOpts" in doc else None
                                except Refused as error:
                                    config_valid = False
                                    config_error = str(error)
                    finally:
                        os.close(inst_fd)
        except Refused:
            private_ok = False

    limactl = shutil.which("limactl")
    limactl_status = "Unavailable"
    if limactl and private_ok:
        env = {"HOME": str(Path.home()), "LIMA_HOME": str(home), "PATH": os.environ.get("PATH", PATH), "LC_ALL": "C"}
        proc = subprocess.run(
            [limactl, "list", "--format", "{{.Status}}", INSTANCE],
            env=env, capture_output=True, text=True, timeout=15,
        )
        text = proc.stdout.strip()
        limactl_status = text if proc.returncode == 0 and text else "NotCreated"

    if interrupted:
        next_step = "VM marked interrupted; stop, delete, and recreate the dedicated instance before clearing the marker."
    elif not exists or (private_ok and not instance_exists):
        next_step = f"Run `lirci --lima-home {home} vm init --from-ubuntu-sums SHA256SUMS --verify-gpg SHA256SUMS.gpg --gpg-fingerprint <40-HEX> --release-dir releases/noble/release-YYYYMMDD --start`."
    elif not private_ok:
        next_step = f"Fix permissions: `chmod 700 {home}`."
    elif config_valid is False:
        next_step = f"Instance config refused ({config_error}); recreate using LIRCI's plain template."
    elif limactl_status != "Running":
        next_step = f"Start the VM: `LIMA_HOME={home} limactl start -y {INSTANCE}` then run `lirci --lima-home {home} doctor --json`."
    else:
        next_step = f"Run `lirci --lima-home {home} doctor --json` to verify runtime fingerprint."

    return {
        "schema": 1,
        "lima_home": str(home),
        "instance": INSTANCE,
        "exists": exists,
        "is_symlink": is_symlink,
        "private_permissions_ok": private_ok,
        "interrupted_marker": interrupted,
        "instance_exists": instance_exists,
        "config_valid": config_valid,
        "config_error": config_error,
        "profile": profile_kind,
        "host_loopback": host_loopback,
        "limactl_found": bool(limactl),
        "limactl_status": limactl_status,
        "next_step": next_step,
    }


def vm_init(args) -> tuple[dict, int]:
    home = _resolve_lima_home(args)
    gpg_fingerprint = None
    verify_gpg = getattr(args, "verify_gpg", None)
    expected_fpr = getattr(args, "gpg_fingerprint", None)
    gpg_keyring = getattr(args, "gpg_keyring", None)
    if args.from_ubuntu_sums is not None:
        if not args.release_dir:
            raise Refused("VM_RELEASE_DIR_REQUIRED: pass --release-dir with --from-ubuntu-sums")
        if args.image_path or args.image_sha256:
            raise Refused("VM_IMAGE_CONFLICT: use either --from-ubuntu-sums or --image-path/--image-sha256")
        if verify_gpg is not None:
            if not expected_fpr:
                raise Refused("VM_GPG_FINGERPRINT_REQUIRED: pass --gpg-fingerprint <40-hex> with --verify-gpg")
            gpg_fingerprint, sums_bytes = verify_gpg_signature(
                args.from_ubuntu_sums, verify_gpg, expected_fpr, keyring_path=gpg_keyring
            )
            image_path, image_sha256 = parse_ubuntu_sha256sums_bytes(sums_bytes, args.release_dir)
        else:
            if expected_fpr or gpg_keyring is not None:
                raise Refused("VM_GPG_SIG_REQUIRED: pass --verify-gpg with --gpg-fingerprint/--gpg-keyring")
            image_path, image_sha256 = parse_ubuntu_sha256sums(args.from_ubuntu_sums, args.release_dir)
    else:
        if verify_gpg is not None or expected_fpr or gpg_keyring is not None:
            raise Refused("VM_GPG_REQUIRES_SUMS: pass --from-ubuntu-sums with --verify-gpg")
        if not args.image_path or not args.image_sha256:
            raise Refused("VM_IMAGE_REQUIRED: pass --image-path and --image-sha256, or --from-ubuntu-sums and --release-dir")
        image_path, image_sha256 = args.image_path, args.image_sha256

    rendered = render_template(
        profile_name=args.profile,
        image_path=image_path,
        image_sha256=image_sha256,
        cpus=args.cpus,
        memory=args.memory,
        disk=args.disk,
        template_dir=args.template_dir,
    )
    config_sha = digest(rendered)
    gpg_meta = {
        "gpg_verified_by_lirci": gpg_fingerprint is not None,
        "gpg_signer_fingerprint": gpg_fingerprint,
        "checksum_notice": (
            f"Detached GPG signature verified against pinned fingerprint {gpg_fingerprint}."
            if gpg_fingerprint is not None
            else "SHA-256 was not GPG-verified by LIRCI; ensure SHA256SUMS was verified against Canonical's signing key before trusting this image."
        ),
    }

    if args.dry_run:
        return {
            "schema": 1,
            "dry_run": True,
            "lima_home": str(home),
            "instance": INSTANCE,
            "profile": args.profile,
            "image_path": image_path,
            "image_sha256": image_sha256,
            "config_sha256": config_sha,
            **gpg_meta,
            "config_yaml": rendered.decode("utf-8"),
        }, 0

    os.umask(0o077)
    try:
        home.mkdir(mode=0o700, parents=False)
    except FileExistsError as error:
        raise Refused("VM_HOME_EXISTS: choose a new private --lima-home directory") from error

    config_name = f"{INSTANCE}.yaml"
    config_file = home / config_name
    with private_dir(home) as home_fd:
        fd = os.open(config_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode=0o600, dir_fd=home_fd)
        with os.fdopen(fd, "wb") as stream:
            stream.write(rendered)

    started = False
    if args.start:
        limactl = shutil.which("limactl")
        if not limactl:
            raise Refused("BACKEND_UNAVAILABLE: limactl not found")
        env = {"HOME": str(Path.home()), "LIMA_HOME": str(home), "PATH": os.environ.get("PATH", PATH), "LC_ALL": "C"}
        proc = subprocess.run(
            [limactl, "start", f"--name={INSTANCE}", "--tty=false", str(config_file)],
            env=env, timeout=900,
        )
        if proc.returncode != 0:
            raise Refused(f"VM_START_FAILED: limactl exited with {proc.returncode}")
        started = True

    return {
        "schema": 1,
        "dry_run": False,
        "started": started,
        "lima_home": str(home),
        "instance": INSTANCE,
        "profile": args.profile,
        "config_file": str(config_file),
        "config_sha256": config_sha,
        **gpg_meta,
        "next_command": (
            f"lirci --lima-home {home} doctor --json"
            if started
            else f"LIMA_HOME={home} limactl start --name={INSTANCE} --tty=false {config_file}"
        ),
    }, 0


def dispatch(args) -> tuple[dict, int]:
    if args.vm_action == "status":
        return vm_status(_resolve_lima_home(args)), 0
    return vm_init(args)
