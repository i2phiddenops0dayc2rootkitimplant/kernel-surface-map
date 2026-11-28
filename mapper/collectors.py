"""Collectors for local hardening evidence.

Only metadata is read: procfs text, service unit files, file modes, and
capability xattrs. File contents from scanned binary directories are never
opened, and private key material is skipped by name.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field

from .paths import Root

SYSCTL_PATHS = {
    "kernel.osrelease": "proc/sys/kernel/osrelease",
    "kernel.kptr_restrict": "proc/sys/kernel/kptr_restrict",
    "kernel.dmesg_restrict": "proc/sys/kernel/dmesg_restrict",
    "kernel.yama.ptrace_scope": "proc/sys/kernel/yama/ptrace_scope",
    "kernel.randomize_va_space": "proc/sys/kernel/randomize_va_space",
    "kernel.kexec_load_disabled": "proc/sys/kernel/kexec_load_disabled",
    "fs.protected_symlinks": "proc/sys/fs/protected_symlinks",
    "fs.protected_hardlinks": "proc/sys/fs/protected_hardlinks",
    "net.ipv4.ip_forward": "proc/sys/net/ipv4/ip_forward",
}

SERVICE_DIRS = ("etc/systemd/system", "lib/systemd/system", "usr/lib/systemd/system")

PRIVATE_KEY_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "identity", "ssh_host_key"}
)
PRIVATE_KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks")
SKIP_DIR_NAMES = frozenset({".ssh", ".gnupg", ".pki"})


@dataclass
class Snapshot:
    root: str
    scan_dirs: list = field(default_factory=list)
    kernel_release: str = ""
    kernel_source: str = ""
    sysctls: dict = field(default_factory=dict)
    modules: list = field(default_factory=list)
    module_source: str = ""
    listeners: list = field(default_factory=list)
    listener_sources: list = field(default_factory=list)
    mounts: list = field(default_factory=list)
    mount_source: str = ""
    suid_binaries: list = field(default_factory=list)
    cap_binaries: list = field(default_factory=list)
    services: list = field(default_factory=list)


def _is_private_key(path):
    name = os.path.basename(path).lower()
    if name in PRIVATE_KEY_NAMES or name.endswith(PRIVATE_KEY_SUFFIXES):
        return True
    parts = path.replace("\\", "/").split("/")
    return any(part in SKIP_DIR_NAMES for part in parts)


def collect_kernel(root):
    """Return (release, release_source, sysctl_map)."""
    release, source = root.read_text(SYSCTL_PATHS["kernel.osrelease"])
    values = {}
    for key, relative in SYSCTL_PATHS.items():
        text, path = root.read_text(relative)
        values[key] = {
            "value": text.strip() if text else None,
            "source": path or os.path.join(root.real, relative.lstrip("/")),
        }
    return (release.strip() if release else ""), (source or ""), values


def collect_modules(root):
    text, source = root.read_text("proc/modules")
    modules = []
    if text:
        for number, line in enumerate(text.splitlines(), 1):
            fields = line.split()
            if fields:
                modules.append(
                    {
                        "name": fields[0],
                        "line": number,
                        "source": source,
                    }
                )
    return modules, (source or os.path.join(root.real, "proc/modules"))


LISTENER_FILES = (
    ("tcp", "proc/net/tcp", "0A"),
    ("tcp6", "proc/net/tcp6", "0A"),
    ("udp", "proc/net/udp", "07"),
    ("udp6", "proc/net/udp6", "07"),
)


def collect_listeners(root):
    listeners = []
    sources = []
    for protocol, relative, wanted_state in LISTENER_FILES:
        text, source = root.read_text(relative)
        path = source or os.path.join(root.real, relative.lstrip("/"))
        if path not in sources:
            sources.append(path)
        if not text:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            fields = line.split()
            if len(fields) < 4 or fields[3] != wanted_state:
                continue
            local = fields[1]
            try:
                port = int(local.rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                port = None
            listeners.append(
                {
                    "protocol": protocol,
                    "state": wanted_state,
                    "local": local,
                    "port": port,
                    "line": number,
                    "source": path,
                }
            )
    return listeners, sources


def collect_mounts(root):
    text, source = root.read_text("proc/mounts")
    mounts = []
    if text:
        for number, line in enumerate(text.splitlines(), 1):
            fields = line.split()
            if len(fields) < 4:
                continue
            mounts.append(
                {
                    "device": fields[0],
                    "mountpoint": fields[1],
                    "fstype": fields[2],
                    "options": fields[3].split(","),
                    "line": number,
                    "source": source,
                }
            )
    return mounts, (source or os.path.join(root.real, "proc/mounts"))


def collect_binaries(root, scan_dirs):
    """Inspect modes and capability xattrs without opening file contents."""
    suid = []
    caps = []
    for directory in scan_dirs:
        for current, dirnames, filenames in os.walk(directory, followlinks=False):
            dirnames[:] = [
                name
                for name in dirnames
                if name not in SKIP_DIR_NAMES
                and not os.path.islink(os.path.join(current, name))
            ]
            for name in sorted(filenames):
                path = os.path.join(current, name)
                if _is_private_key(path) or os.path.islink(path):
                    continue
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    suid.append(
                        {
                            "path": path,
                            "mode": oct(stat.S_IMODE(info.st_mode)),
                            "source": path,
                        }
                    )
                try:
                    value = os.getxattr(path, "security.capability", follow_symlinks=False)
                except (OSError, AttributeError, TypeError):
                    value = None
                if value:
                    caps.append(
                        {
                            "path": path,
                            "capability": value.hex(),
                            "source": path,
                        }
                    )
    return suid, caps


def collect_services(root):
    services = []
    for relative in SERVICE_DIRS:
        directory = root.resolve(relative)
        if directory is None or not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".service"):
                continue
            path = os.path.join(directory, name)
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            text, source = root.read_text(os.path.relpath(path, root.real))
            if not text:
                continue
            reasons = []
            user = ""
            for number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped[0] in "#;[" or "=" not in stripped:
                    continue
                key, value = (part.strip() for part in stripped.split("=", 1))
                if key == "User":
                    user = value
                    if value in ("root", "0"):
                        reasons.append({"line": number, "text": "User=root"})
                elif key in ("Capabilities", "AmbientCapabilities", "CapabilityBoundingSet"):
                    if value and value.lower() != "none":
                        reasons.append(
                            {"line": number, "text": (key + "=" + value)[:160]}
                        )
                elif key == "NoNewPrivileges" and value.lower() in ("false", "no", "0"):
                    reasons.append({"line": number, "text": "NoNewPrivileges=" + value})
            services.append(
                {
                    "name": name,
                    "user": user,
                    "elevated": bool(reasons),
                    "reasons": reasons,
                    "source": source,
                }
            )
    return services


def collect_snapshot(root, scan_dirs):
    """Collect all inventory data for a root and a list of absolute scan dirs."""
    if not isinstance(root, Root):
        raise TypeError("root must be a Root instance")
    release, kernel_source, sysctls = collect_kernel(root)
    modules, module_source = collect_modules(root)
    listeners, listener_sources = collect_listeners(root)
    mounts, mount_source = collect_mounts(root)
    suid, caps = collect_binaries(root, scan_dirs)
    services = collect_services(root)
    return Snapshot(
        root=root.real,
        scan_dirs=list(scan_dirs),
        kernel_release=release,
        kernel_source=kernel_source,
        sysctls=sysctls,
        modules=modules,
        module_source=module_source,
        listeners=listeners,
        listener_sources=listener_sources,
        mounts=mounts,
        mount_source=mount_source,
        suid_binaries=suid,
        cap_binaries=caps,
        services=services,
    )
