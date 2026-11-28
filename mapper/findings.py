"""Ranked, explainable findings built from collected inventory.

Every finding keeps the exact path it came from so a reviewer can trace a
claim back to a single file or line.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_WEIGHT = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 0}

SYSCTL_RULES = {
    "kernel.kptr_restrict": ("0", "high", "Kernel pointers are readable by unprivileged processes."),
    "kernel.dmesg_restrict": ("0", "medium", "Kernel log output is readable by unprivileged processes."),
    "kernel.yama.ptrace_scope": ("0", "high", "Process tracing is not restricted to descendants."),
    "kernel.randomize_va_space": ("0", "high", "Address space layout randomization is disabled."),
    "kernel.kexec_load_disabled": ("0", "medium", "Loading another kernel image is not disabled."),
    "fs.protected_symlinks": ("0", "medium", "Symlink following in world-writable directories is unprotected."),
    "fs.protected_hardlinks": ("0", "medium", "Hard link creation is not restricted by ownership."),
    "net.ipv4.ip_forward": ("1", "low", "IPv4 packet forwarding is enabled."),
}

MOUNT_POINTS_OF_INTEREST = ("/tmp", "/var/tmp", "/dev/shm", "/home")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    rationale: str
    evidence: list = field(default_factory=list)
    recommendation: str = ""
    score: int = 0

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "score": self.score,
            "rationale": self.rationale,
            "evidence": list(self.evidence),
            "recommendation": self.recommendation,
        }


def _finding(fid, title, severity, rationale, evidence, recommendation):
    score = SEVERITY_WEIGHT[severity] + min(len(evidence), 6) * 2
    return Finding(
        id=fid,
        title=title,
        severity=severity,
        rationale=rationale,
        evidence=evidence,
        recommendation=recommendation,
        score=score,
    )


def _sysctl_findings(snapshot):
    result = []
    for number, (key, (risky, severity, rationale)) in enumerate(SYSCTL_RULES.items(), 10):
        entry = snapshot.sysctls.get(key)
        if not entry:
            continue
        value = entry["value"]
        if value is None:
            evidence = [{"source": entry["source"], "detail": key + " could not be read"}]
            result.append(
                _finding(
                    "KSM-%03d" % number,
                    "Missing sysctl value: " + key,
                    "low",
                    "The expected procfs file was absent or unreadable in the mapped root.",
                    evidence,
                    "Confirm the host exposes this sysctl and rerun the mapper with that root.",
                )
            )
            continue
        if value != risky:
            continue
        result.append(
            _finding(
                "KSM-%03d" % number,
                "Sysctl needs review: " + key,
                severity,
                rationale,
                [{"source": entry["source"], "detail": key + " = " + value}],
                "Compare this value with the site hardening baseline before changing it.",
            )
        )
    return result


def _mount_findings(snapshot):
    result = []
    index = 0
    for mount in snapshot.mounts:
        point = mount["mountpoint"]
        if point not in MOUNT_POINTS_OF_INTEREST:
            continue
        options = set(mount["options"])
        missing = [name for name in ("nosuid", "nodev", "noexec") if name not in options]
        if not missing and not (point in ("/tmp", "/dev/shm") and "noexec" not in options):
            continue
        severity = "high" if point in ("/tmp", "/dev/shm") and "nosuid" in missing else "medium"
        detail = "%s on %s (%s); missing: %s" % (
            mount["fstype"],
            point,
            mount["device"],
            ", ".join(missing) if missing else "none",
        )
        fid = "KSM-%03d" % (30 + index)
        index += 1
        result.append(
            _finding(
                fid,
                "Mount options need review: " + point,
                severity,
                "The mount permits options that increase the impact of file placement bugs.",
                [{"source": mount["source"], "detail": "line %d: %s" % (mount["line"], detail)}],
                "Review the fstab or unit that defines this mount and align it with the baseline.",
            )
        )
    return result


def build_findings(snapshot):
    """Return findings sorted by descending score, then by identifier."""
    findings = []

    findings.append(
        _finding(
            "KSM-001",
            "Kernel release inventory",
            "info",
            "The release string anchors the rest of the surface map to a specific kernel build.",
            [{"source": snapshot.kernel_source, "detail": "release: " + (snapshot.kernel_release or "unavailable")}],
            "Record this release with the engagement evidence set.",
        )
    )

    entry = snapshot.sysctls.get("kernel.osrelease")
    if entry and entry["value"] is None:
        findings[-1].evidence.append(
            {"source": entry["source"], "detail": "release file was absent or unreadable"}
        )

    findings.extend(_sysctl_findings(snapshot))

    findings.append(
        _finding(
            "KSM-020",
            "Loaded kernel modules",
            "info",
            "Module inventory shows which optional kernel surfaces are active on this host.",
            [{"source": snapshot.module_source, "detail": "%d module entries" % len(snapshot.modules)}],
            "Compare the list against the approved module baseline for this role.",
        )
    )

    listener_evidence = [
        {"source": source, "detail": "parsed listening entries"}
        for source in snapshot.listener_sources
    ] or [{"source": snapshot.root + "/proc/net/tcp", "detail": "no listener tables readable"}]
    findings.append(
        _finding(
            "KSM-021",
            "Listening socket summary",
            "info",
            "Local listening sockets are summarized from procfs text; addresses stay in encoded form.",
            listener_evidence,
            "Reconcile the port list with the expected service inventory.",
        )
    )

    findings.extend(_mount_findings(snapshot))

    if snapshot.suid_binaries:
        evidence = [
            {"source": item["source"], "detail": "mode " + item["mode"]}
            for item in snapshot.suid_binaries[:20]
        ]
        severity = "high" if len(snapshot.suid_binaries) > 3 else "medium"
        findings.append(
            _finding(
                "KSM-040",
                "Set-user-ID and set-group-ID binaries",
                severity,
                "%d binaries carry elevated execution bits in the selected scan directories."
                % len(snapshot.suid_binaries),
                evidence,
                "Review each entry against the approved binary baseline for this role.",
            )
        )

    if snapshot.cap_binaries:
        findings.append(
            _finding(
                "KSM-041",
                "File capability assignments",
                "medium",
                "%d files carry security.capability metadata." % len(snapshot.cap_binaries),
                [
                    {"source": item["source"], "detail": "capability bytes: " + item["capability"]}
                    for item in snapshot.cap_binaries[:20]
                ],
                "Confirm each capability assignment is required by the installed package.",
            )
        )

    for number, service in enumerate(
        [item for item in snapshot.services if item["elevated"]], 50
    ):
        evidence = [
            {"source": service["source"], "detail": "line %d: %s" % (reason["line"], reason["text"])}
            for reason in service["reasons"]
        ]
        findings.append(
            _finding(
                "KSM-%03d" % number,
                "Elevated systemd unit: " + service["name"],
                "high",
                "The unit declares root identity or capability privileges without a matching restriction.",
                evidence,
                "Compare the unit with the service hardening baseline for this host.",
            )
        )

    findings.sort(key=lambda item: (-item.score, item.id))
    return findings
