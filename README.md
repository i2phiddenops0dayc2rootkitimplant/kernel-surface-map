# kernel-surface-map

A read-only mapper for the local Linux hardening surface. It collects kernel and sysctl values, loaded modules, listening socket summaries, mount options, set-ID and capability binaries, and elevated systemd units, then produces ranked JSON and Markdown reports. Every finding points at the exact file path and, where relevant, the line number it came from.

## Features

- Constrained to `--root`; paths outside that tree are rejected.
- Procfs text for kernel release, selected sysctls, module list, TCP and UDP tables, and mounts.
- SUID/SGID and `security.capability` metadata from user-selected directories; file contents in those directories are never opened.
- Private key filenames and directories are skipped by name.
- Systemd unit parsing for root identity, capabilities, and disabled `NoNewPrivileges`.
- Explainable ranking: severity weight plus an evidence-count bonus, with the reasoning and source path recorded for each finding.
- Python 3 standard library only. No network calls, no telemetry, no writes to system paths.

## Install

Copy the repository onto the machine and run the entry point with Python 3.9 or newer. There is no build step and no package installation.

```
git clone <your-fork-url> kernel-surface-map
cd kernel-surface-map
python3 map.py --help
```

## Usage

Map the live root, restricting binary checks to two directories, and write reports into a local output directory:

```
python3 map.py --root / --scan-dir usr/bin --scan-dir usr/sbin --out-dir ./out
```

Map a mounted image or a fixture tree instead of the running host:

```
python3 map.py --root /srv/mapped-root --scan-dir usr/bin --out-dir ./out
```

Print Markdown to stdout while still writing JSON:

```
python3 map.py --root /srv/mapped-root --scan-dir usr/bin --stdout --json surface.json --out-dir ./out
```

Options:

| Flag | Purpose |
|---|---|
| `--root PATH` | Tree to inspect; all evidence paths stay below it. Default `/`. |
| `--scan-dir PATH` | Directory for set-ID and capability checks; repeatable. Relative names resolve below `--root`. |
| `--out-dir DIR` | Destination for report files. Default current directory. Protected system directories are refused. |
| `--json FILE` | JSON file name inside `--out-dir`. Default `surface-map.json`. |
| `--markdown FILE` | Markdown file name inside `--out-dir`. Default `surface-map.md`. |
| `--stdout` | Print Markdown to stdout instead of writing the Markdown file. |
| `--version` | Print the version and exit. |

Exit codes: `0` success, `1` failure, `2` usage or configuration error.

## Output

The JSON document carries a summary, the ranked findings, and the raw inventory with its source paths. The Markdown report contains Scope, Summary, Findings, and Appendix sections. See `examples/sample_report.md` for a short report produced from a synthetic root.

## Tests

```
python3 -m unittest discover -s tests
```

The tests build synthetic procfs trees in temporary directories. They do not read the host's real `/proc`, do not depend on installed packages, and check that private key content never appears in a report.

## Limitations

- The mapper reads metadata; it does not verify whether a listed binary is safe or whether a sysctl value is correct for a given role.
- Addresses from procfs stay in encoded form; the tool does not resolve or connect to anything.
- Capability xattrs may be unavailable on some filesystems; those files are simply omitted from that inventory.
- With `--root /` the tool sees the live host state. Use a mounted image or fixture root when reviewing captured evidence.
- Existing output files are never overwritten; remove or rename them before a rerun.
