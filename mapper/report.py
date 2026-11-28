"""JSON and Markdown rendering for the surface map."""

from __future__ import annotations

import json

from . import VERSION

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _summary(findings):
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def render_json(snapshot, findings, collected_at):
    payload = {
        "tool": "kernel-surface-map",
        "version": VERSION,
        "root": snapshot.root,
        "collected_at": collected_at,
        "summary": _summary(findings),
        "findings": [finding.to_dict() for finding in findings],
        "inventory": {
            "kernel_release": snapshot.kernel_release,
            "kernel_source": snapshot.kernel_source,
            "sysctls": snapshot.sysctls,
            "modules": snapshot.modules,
            "module_source": snapshot.module_source,
            "listeners": snapshot.listeners,
            "listener_sources": snapshot.listener_sources,
            "mounts": snapshot.mounts,
            "mount_source": snapshot.mount_source,
            "suid_binaries": snapshot.suid_binaries,
            "cap_binaries": snapshot.cap_binaries,
            "services": snapshot.services,
            "scan_dirs": snapshot.scan_dirs,
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_markdown(snapshot, findings, collected_at):
    lines = [
        "# Linux hardening surface map",
        "",
        "- Collected: " + collected_at,
        "- Mapped root: `" + snapshot.root + "`",
        "- Mapper version: " + VERSION,
        "",
        "## Scope",
        "",
        "This report maps local hardening evidence below the mapped root. "
        "Every collector reads metadata only; no files, services, modules, "
        "or kernel settings were changed. Private key material is excluded "
        "from binary scans by name and is never opened.",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    counts = _summary(findings)
    for name in SEVERITY_ORDER:
        lines.append("| " + name + " | " + str(counts[name]) + " |")
    lines.extend(["", "| Finding | Severity | Score |", "|---|---|---:|"])
    for finding in findings:
        lines.append(
            "| " + finding.id + " | " + finding.severity + " | " + str(finding.score) + " |"
        )

    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No findings were produced from the supplied inventory.")
    for finding in findings:
        lines.extend(
            [
                "### " + finding.id + " - " + finding.title,
                "",
                "- Severity: " + finding.severity,
                "- Rank score: " + str(finding.score),
                "",
                finding.rationale,
                "",
                "Evidence:",
                "",
            ]
        )
        for item in finding.evidence:
            lines.append("- `" + str(item["source"]) + "` - " + str(item["detail"]))
        lines.extend(["", "Recommendation: " + finding.recommendation, ""])

    lines.extend(
        [
            "## Appendix",
            "",
            "Collectors and their evidence sources:",
            "",
            "- `collect_kernel` - procfs sysctl files below `proc/sys`.",
            "- `collect_modules` - `" + snapshot.module_source + "`.",
            "- `collect_listeners` - procfs TCP and UDP tables.",
            "- `collect_mounts` - `" + snapshot.mount_source + "`.",
            "- `collect_binaries` - file modes and capability xattrs in "
            + str(len(snapshot.scan_dirs))
            + " selected directories.",
            "- `collect_services` - systemd unit files under `etc/systemd/system`, "
            "`lib/systemd/system`, and `usr/lib/systemd/system`.",
            "",
            "Rank scores combine a severity weight with an evidence-count bonus. "
            "The exact source path is listed for every item of evidence.",
            "",
        ]
    )
    return "\n".join(lines)
