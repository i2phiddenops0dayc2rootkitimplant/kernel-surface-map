"""Tests for the surface mapper using synthetic trees only."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from mapper import VERSION  # noqa: E402
from mapper.collectors import collect_snapshot  # noqa: E402
from mapper.findings import build_findings  # noqa: E402
from mapper.paths import Root  # noqa: E402
from mapper.report import render_json, render_markdown  # noqa: E402


class Fixture:
    SENTINEL = "SENTINEL_PRIVATE_KEY_CONTENT_NEVER_OPENED"

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ksm-fixture-")
        self.base = self.tmp.name
        self.root = Root(self.base)
        self.write("proc/sys/kernel/osrelease", "6.8.0-fixture\n")
        self.write("proc/sys/kernel/kptr_restrict", "0\n")
        self.write("proc/sys/kernel/dmesg_restrict", "0\n")
        self.write("proc/sys/kernel/yama/ptrace_scope", "0\n")
        self.write("proc/sys/kernel/randomize_va_space", "2\n")
        self.write("proc/sys/kernel/kexec_load_disabled", "0\n")
        self.write("proc/sys/fs/protected_symlinks", "1\n")
        self.write("proc/sys/fs/protected_hardlinks", "1\n")
        self.write("proc/sys/net/ipv4/ip_forward", "1\n")
        self.write("proc/modules", "nf_tables 20480 0 - Live 0x0\nloop 16384 0 - Live 0x0\n")
        self.write(
            "proc/net/tcp",
            "  sl local_address rem_address st tx_queue:rx_queue\n"
            "  0: 0100007F:0016 00000000:0000 0A 00000000:00000000\n",
        )
        self.write(
            "proc/net/udp",
            "  sl local_address rem_address st tx_queue:rx_queue\n"
            "  1: 00000000:0035 00000000:0000 07 00000000:00000000\n",
        )
        self.write(
            "proc/mounts",
            "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
            "rootfs / ext4 rw,relatime 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec 0 0\n",
        )
        self.write(
            "etc/systemd/system/elevated.service",
            "[Unit]\nDescription=Fixture service\n\n"
            "[Service]\nUser=root\nNoNewPrivileges=false\nCapabilities=cap_net_raw+ep\n",
        )
        self.write(
            "etc/systemd/system/hardened.service",
            "[Service]\nUser=svc\nNoNewPrivileges=true\n",
        )
        self.tool = self.write("usr/bin/fixture-tool", "fixture binary placeholder\n")
        os.chmod(self.tool, 0o4755)
        self.secret = self.write("usr/bin/id_rsa", self.SENTINEL)
        os.chmod(self.secret, 0o4755)

    def write(self, relative, text):
        path = os.path.join(self.base, relative.lstrip("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def snapshot(self):
        return collect_snapshot(self.root, [os.path.join(self.base, "usr/bin")])

    def close(self):
        self.tmp.cleanup()


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def test_kernel_sysctl_sources_are_exact(self):
        snap = self.fixture.snapshot()
        self.assertEqual(snap.kernel_release, "6.8.0-fixture")
        self.assertEqual(snap.kernel_source, os.path.join(self.fixture.base, "proc/sys/kernel/osrelease"))
        self.assertEqual(snap.sysctls["kernel.kptr_restrict"]["value"], "0")
        self.assertEqual(
            snap.sysctls["kernel.kptr_restrict"]["source"],
            os.path.join(self.fixture.base, "proc/sys/kernel/kptr_restrict"),
        )

    def test_modules_listeners_and_mounts(self):
        snap = self.fixture.snapshot()
        self.assertEqual([item["name"] for item in snap.modules], ["nf_tables", "loop"])
        tcp = [item for item in snap.listeners if item["protocol"] == "tcp"]
        self.assertEqual(len(tcp), 1)
        self.assertEqual(tcp[0]["port"], 22)
        self.assertEqual(tcp[0]["state"], "0A")
        udp = [item for item in snap.listeners if item["protocol"] == "udp"]
        self.assertEqual(len(udp), 1)
        mounts = {item["mountpoint"]: item for item in snap.mounts}
        self.assertIn("nosuid", mounts["/tmp"]["options"])
        self.assertNotIn("noexec", mounts["/tmp"]["options"])

    def test_binary_scan_skips_private_key_material(self):
        snap = self.fixture.snapshot()
        paths = [item["path"] for item in snap.suid_binaries]
        self.assertIn(self.fixture.tool, paths)
        self.assertNotIn(self.fixture.secret, paths)
        findings = build_findings(snap)
        text = render_markdown(snap, findings, "2026-01-01T00:00:00Z")
        text += render_json(snap, findings, "2026-01-01T00:00:00Z")
        self.assertNotIn(Fixture.SENTINEL, text)

    def test_service_elevation_reasons_have_line_numbers(self):
        snap = self.fixture.snapshot()
        elevated = [item for item in snap.services if item["elevated"]]
        self.assertEqual(len(elevated), 1)
        self.assertEqual(elevated[0]["name"], "elevated.service")
        self.assertTrue(all("line" in reason for reason in elevated[0]["reasons"]))


class FindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.snapshot = self.fixture.snapshot()
        self.findings = build_findings(self.snapshot)

    def tearDown(self):
        self.fixture.close()

    def test_ranking_is_descending_and_ids_unique(self):
        scores = [item.score for item in self.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        ids = [item.id for item in self.findings]
        self.assertEqual(len(ids), len(set(ids)))

    def test_expected_rule_ids_and_exact_evidence_paths(self):
        ids = {item.id for item in self.findings}
        for expected in ("KSM-001", "KSM-010", "KSM-011", "KSM-012", "KSM-030", "KSM-040", "KSM-050"):
            self.assertIn(expected, ids)
        for finding in self.findings:
            self.assertTrue(finding.evidence)
            for item in finding.evidence:
                self.assertTrue(
                    item["source"].startswith(self.fixture.base),
                    item["source"] + " is outside the fixture root",
                )

    def test_report_sections_and_json_shape(self):
        markdown = render_markdown(self.snapshot, self.findings, "2026-01-01T00:00:00Z")
        for section in ("## Scope", "## Summary", "## Findings", "## Appendix"):
            self.assertIn(section, markdown)
        payload = json.loads(render_json(self.snapshot, self.findings, "2026-01-01T00:00:00Z"))
        self.assertEqual(payload["tool"], "kernel-surface-map")
        self.assertEqual(payload["version"], VERSION)
        self.assertEqual(payload["summary"]["high"], sum(1 for f in self.findings if f.severity == "high"))


class PathTests(unittest.TestCase):
    def test_root_confinement_rejects_parent_escape(self):
        with tempfile.TemporaryDirectory(prefix="ksm-paths-") as base:
            root = Root(base)
            self.assertIsNone(root.resolve("../../etc/passwd"))
            self.assertTrue(root.resolve("proc/net/tcp").startswith(base))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def run_cli(self, args):
        return subprocess.run(
            [sys.executable, os.path.join(REPO, "map.py")] + args,
            cwd=REPO,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_help_and_version(self):
        help_result = self.run_cli(["--help"])
        self.assertEqual(help_result.returncode, 0)
        for flag in ("--root", "--scan-dir", "--out-dir", "--version"):
            self.assertIn(flag, help_result.stdout)
        version_result = self.run_cli(["--version"])
        self.assertEqual(version_result.returncode, 0)
        self.assertIn(VERSION, version_result.stdout)

    def test_functional_invocation_with_fixture(self):
        out = os.path.join(self.fixture.base, "output")
        os.makedirs(out, exist_ok=True)
        result = self.run_cli(
            ["--root", self.fixture.base, "--scan-dir", "usr/bin", "--out-dir", out]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("wrote " + os.path.join(out, "surface-map.md"), result.stdout)
        with open(os.path.join(out, "surface-map.json"), encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["root"], os.path.realpath(self.fixture.base))
        self.assertTrue(payload["findings"])
        with open(os.path.join(out, "surface-map.md"), encoding="utf-8") as handle:
            markdown = handle.read()
        self.assertIn("6.8.0-fixture", markdown)
        self.assertNotIn(Fixture.SENTINEL, markdown)

    def test_invalid_root_and_protected_output_exit_two(self):
        missing = self.run_cli(["--root", os.path.join(self.fixture.base, "absent")])
        self.assertEqual(missing.returncode, 2)
        protected = self.run_cli(["--root", self.fixture.base, "--out-dir", "/etc"])
        self.assertEqual(protected.returncode, 2)
        self.assertIn("protected system path", protected.stderr)


if __name__ == "__main__":
    unittest.main()
