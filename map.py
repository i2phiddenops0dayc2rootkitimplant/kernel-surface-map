#!/usr/bin/env python3
"""Read-only Linux hardening surface mapper.

Every inspection stays below --root. Reports are written only into a
user-selected output directory that is not a protected system location.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

from mapper import VERSION
from mapper.collectors import collect_snapshot
from mapper.findings import build_findings
from mapper.paths import PathError, Root, resolve_output_dir
from mapper.report import render_json, render_markdown


def build_parser():
    parser = argparse.ArgumentParser(
        prog="map.py",
        description=(
            "Map a Linux hardening surface from local procfs, sysctl, mount, "
            "binary, and service metadata. Read-only; nothing is modified."
        ),
        epilog=(
            "Exit codes: 0 success, 1 failure, 2 usage or configuration error."
        ),
    )
    parser.add_argument(
        "--root",
        default="/",
        metavar="PATH",
        help="tree to inspect; every evidence path is constrained below it (default: /)",
    )
    parser.add_argument(
        "--scan-dir",
        action="append",
        default=[],
        metavar="PATH",
        help="directory to inspect for set-user-ID and capability binaries; "
        "repeatable, resolved below --root (default: usr/bin and usr/sbin when present)",
    )
    parser.add_argument(
        "--out-dir",
        default=".",
        metavar="DIR",
        help="directory for surface-map.json and surface-map.md (default: current directory)",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help="override the JSON output file name inside --out-dir",
    )
    parser.add_argument(
        "--markdown",
        metavar="FILE",
        help="override the Markdown output file name inside --out-dir",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="print the Markdown report to stdout instead of writing a Markdown file",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    return parser


def _default_scan_dirs(root):
    candidates = ("usr/bin", "usr/sbin", "bin", "sbin")
    return [name for name in candidates if root.resolve(name) and os.path.isdir(root.resolve(name))]


def _write(path, text):
    if os.path.islink(path) or os.path.exists(path):
        raise PathError("refusing to overwrite an existing path: " + path)
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(text)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        root = Root(args.root)
        out_dir = resolve_output_dir(args.out_dir)
        scan_dirs = args.scan_dir or _default_scan_dirs(root)
        resolved_scans = []
        for item in scan_dirs:
            rel = item.lstrip("/")
            path = root.resolve(rel)
            if path is None or not os.path.isdir(path):
                raise PathError("scan directory is outside --root or missing: " + item)
            resolved_scans.append(path)
    except PathError as exc:
        print("map.py: " + str(exc), file=sys.stderr)
        return 2

    try:
        snapshot = collect_snapshot(root, resolved_scans)
        findings = build_findings(snapshot)
        collected_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        markdown = render_markdown(snapshot, findings, collected_at)
        payload = render_json(snapshot, findings, collected_at)

        if args.stdout:
            sys.stdout.write(markdown)
        else:
            md_name = args.markdown or "surface-map.md"
            json_name = args.json or "surface-map.json"
            for name in (md_name, json_name):
                if os.path.basename(name) != name or name in ("", ".", ".."):
                    raise PathError("output file must be a plain file name: " + name)
            _write(os.path.join(out_dir, md_name), markdown)
            _write(os.path.join(out_dir, json_name), payload)
            print("wrote " + os.path.join(out_dir, md_name))
            print("wrote " + os.path.join(out_dir, json_name))
        return 0
    except (OSError, ValueError) as exc:
        print("map.py: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
