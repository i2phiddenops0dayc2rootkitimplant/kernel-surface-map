# Linux hardening surface map

- Collected: 2026-11-28T06:00:00Z
- Mapped root: `/srv/mapped-root`
- Mapper version: 1.0.0

## Scope

This report maps local hardening evidence below the mapped root. Every collector reads metadata only; no files, services, modules, or kernel settings were changed. Private key material is excluded from binary scans by name and is never opened.

## Summary

| Severity | Count |
|---|---:|
| critical | 0 |
| high | 4 |
| medium | 3 |
| low | 1 |
| info | 3 |

| Finding | Severity | Score |
|---|---|---:|
| KSM-010 | high | 32 |
| KSM-012 | high | 32 |
| KSM-050 | high | 32 |
| KSM-011 | medium | 22 |
| KSM-030 | medium | 22 |
| KSM-013 | high | 32 |
| KSM-040 | medium | 22 |
| KSM-014 | medium | 22 |
| KSM-015 | low | 12 |
| KSM-001 | info | 2 |
| KSM-020 | info | 2 |
| KSM-021 | info | 4 |

## Findings

### KSM-010 - Sysctl needs review: kernel.kptr_restrict

- Severity: high
- Rank score: 32

Kernel pointers are readable by unprivileged processes.

Evidence:

- `/srv/mapped-root/proc/sys/kernel/kptr_restrict` - kernel.kptr_restrict = 0

Recommendation: Compare this value with the site hardening baseline before changing it.

### KSM-030 - Mount options need review: /tmp

- Severity: medium
- Rank score: 22

The mount permits options that increase the impact of file placement bugs.

Evidence:

- `/srv/mapped-root/proc/mounts` - line 1: tmpfs on /tmp (tmpfs); missing: noexec

Recommendation: Review the fstab or unit that defines this mount and align it with the baseline.

### KSM-040 - Set-user-ID and set-group-ID binaries

- Severity: medium
- Rank score: 22

3 binaries carry elevated execution bits in the selected scan directories.

Evidence:

- `/srv/mapped-root/usr/bin/fixture-tool` - mode 0o4755
- `/srv/mapped-root/usr/sbin/fixture-helper` - mode 0o2755
- `/srv/mapped-root/usr/bin/legacy-viewer` - mode 0o4755

Recommendation: Review each entry against the approved binary baseline for this role.

### KSM-050 - Elevated systemd unit: backup-agent.service

- Severity: high
- Rank score: 32

The unit declares root identity or capability privileges without a matching restriction.

Evidence:

- `/srv/mapped-root/etc/systemd/system/backup-agent.service` - line 5: User=root
- `/srv/mapped-root/etc/systemd/system/backup-agent.service` - line 6: NoNewPrivileges=false

Recommendation: Compare the unit with the service hardening baseline for this host.

## Appendix

Collectors and their evidence sources:

- `collect_kernel` - procfs sysctl files below `proc/sys`.
- `collect_modules` - `/srv/mapped-root/proc/modules`.
- `collect_listeners` - procfs TCP and UDP tables.
- `collect_mounts` - `/srv/mapped-root/proc/mounts`.
- `collect_binaries` - file modes and capability xattrs in 2 selected directories.
- `collect_services` - systemd unit files under `etc/systemd/system`, `lib/systemd/system`, and `usr/lib/systemd/system`.

Rank scores combine a severity weight with an evidence-count bonus. The exact source path is listed for every item of evidence.
