"""Names for per-job Docker resources and detection of host filesystem shares."""
import hashlib
import json

# Derive resource names from the attempt and job because Docker names are daemon-wide.
def resource_namespace(attempt, job):
    identity = json.dumps([attempt, job], separators=(",", ":")).encode()
    return "localci-" + hashlib.sha256(identity).hexdigest()[:24]


ROSETTA_MOUNT = ("vz-rosetta", "/mnt/lima-rosetta", "virtiofs")
HOST_SHARE_TYPES = {
    "virtiofs", "9p", "sshfs", "fakeowner", "grpcfuse", "osxfs", "vboxsf",
    "nfs", "nfs4", "cifs", "smb3", "fuse", "smbfs",
}


def host_shares(mounts, *, rosetta=False):
    found = []
    rosetta_count = 0
    tag, target, _ = ROSETTA_MOUNT
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 4:
            found.append("invalid mount record")
            continue
        source, path, filesystem, options = fields[:4]
        if source == tag or path == target or path.startswith(target + "/"):
            flags = options.split(",")
            if rosetta and tuple(fields[:3]) == ROSETTA_MOUNT and "ro" in flags and "rw" not in flags:
                rosetta_count += 1
            else:
                found.append(f"{filesystem} {path}")
        elif filesystem in HOST_SHARE_TYPES or filesystem.startswith("fuse."):
            found.append(f"{filesystem} {path}")
    if rosetta and rosetta_count != 1:
        found.append("expected exactly one read-only Rosetta mount")
    return found
