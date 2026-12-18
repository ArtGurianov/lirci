"""Names for per-job Docker resources and detection of host filesystem shares."""
import hashlib
import json

# Derive resource names from the attempt and job because Docker names are daemon-wide.
def resource_namespace(attempt, job):
    identity = json.dumps([attempt, job], separators=(",", ":")).encode()
    return "localci-" + hashlib.sha256(identity).hexdigest()[:24]


# The dedicated plain VM does not permit host shares, including a Rosetta share.
HOST_SHARE_TYPES = {
    "virtiofs", "9p", "sshfs", "fakeowner", "grpcfuse", "osxfs", "vboxsf",
    "nfs", "nfs4", "cifs", "smb3", "fuse", "smbfs",
}


def host_shares(mounts):
    found = []
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) >= 3 and (fields[2] in HOST_SHARE_TYPES or fields[2].startswith("fuse.")):
            found.append(f"{fields[2]} {fields[1]}")
    return found
