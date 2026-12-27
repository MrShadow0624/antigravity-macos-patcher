#!/usr/bin/env python3
"""Unit tests for source/remote_ssh.py and SSH server discovery helpers."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source"))

try:
    import remote_ssh as rs
    from patcher.manager import discovery
    _IMPORT_ERROR = ""
except ModuleNotFoundError as exc:  # e.g. `packaging` not installed
    rs = None
    discovery = None
    _IMPORT_ERROR = str(exc)


@unittest.skipIf(rs is None, "packaging is not installed: %s" % _IMPORT_ERROR)
class SelectRemoteTargetTests(unittest.TestCase):
    def test_prefers_requested_version(self):
        candidates = [
            "/home/u/.antigravity-hub-server/bin/2.34.0-x64/language_server",
            "/home/u/.antigravity-hub-server/bin/2.43.1-x64/language_server",
        ]
        self.assertEqual(rs.select_remote_target(candidates, "2.34.0"), candidates[0])
        self.assertEqual(rs.select_remote_target(candidates, "2.43.1"), candidates[1])

    def test_falls_back_to_newest_version(self):
        candidates = [
            "/home/u/.antigravity-hub-server/bin/2.34.0-x64/language_server",
            "/home/u/.antigravity-hub-server/bin/2.43.1-x64/language_server",
            "/home/u/.antigravity-hub-server/bin/2.40.0-x64/language_server",
        ]
        self.assertEqual(rs.select_remote_target(candidates), candidates[1])

    def test_prefers_remote_arch(self):
        candidates = [
            "/home/u/.antigravity-hub-server/bin/2.43.1-arm64/language_server",
            "/home/u/.antigravity-hub-server/bin/2.43.1-x64/language_server",
        ]
        self.assertEqual(rs.select_remote_target(candidates, "2.43.1", "x86_64"), candidates[1])
        self.assertEqual(rs.select_remote_target(candidates, "2.43.1", "aarch64"), candidates[0])

    def test_missing_server_reports_install_hint(self):
        with self.assertRaises(LookupError) as ctx:
            rs.select_remote_target([])
        self.assertIn(".antigravity-hub-server", str(ctx.exception))


@unittest.skipIf(rs is None, "packaging is not installed: %s" % _IMPORT_ERROR)
class RemoteScriptTests(unittest.TestCase):
    def test_detect_script_targets_hub_server_layout(self):
        script = rs._detect_script()
        self.assertIn(".antigravity-hub-server/bin/*/language_server", script)
        self.assertIn("CAND=", script)

    def test_detect_script_override_quotes_path(self):
        script = rs._detect_script("/tmp/a b/language_server")
        self.assertIn("'/tmp/a b/language_server'", script)

    def test_apply_script_round_trip_in_shell(self):
        if os.name == "nt":
            raise unittest.SkipTest("POSIX shell test")
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "language_server")
            backup = target + ".agybak"
            original = bytes(range(32))
            with open(target, "wb") as f:
                f.write(original)
            edits = [(4, b"\xc6\x40\x08\x01\x90\x90"), (20, b"\x31\xc0\xc3\x90")]
            patched = bytearray(original)
            for offset, fix in edits:
                patched[offset:offset + len(fix)] = fix
            expected = hashlib.sha256(bytes(patched)).hexdigest()

            script = rs.build_apply_script(target, backup, edits, expected)
            res = subprocess.run(["/bin/sh", "-s"], input=script.encode(), capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertIn(b"PATCHED " + expected.encode(), res.stdout)
            with open(target, "rb") as f:
                self.assertEqual(f.read(), bytes(patched))
            with open(backup, "rb") as f:
                self.assertEqual(f.read(), original)

    def test_apply_script_rolls_back_on_hash_mismatch(self):
        if os.name == "nt":
            raise unittest.SkipTest("POSIX shell test")
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "language_server")
            backup = target + ".agybak"
            original = bytes(range(32))
            with open(target, "wb") as f:
                f.write(original)
            script = rs.build_apply_script(target, backup, [(4, b"\xaa\xbb")], "0" * 64)
            res = subprocess.run(["/bin/sh", "-s"], input=script.encode(), capture_output=True)
            self.assertNotEqual(res.returncode, 0)
            with open(target, "rb") as f:
                self.assertEqual(f.read(), original)


@unittest.skipIf(discovery is None, "packaging is not installed: %s" % _IMPORT_ERROR)
class SshServerDiscoveryTests(unittest.TestCase):
    def test_finds_latest_hub_server_binaries(self):
        if os.name == "nt":
            raise unittest.SkipTest("POSIX layout test")
        with tempfile.TemporaryDirectory() as home:
            older = os.path.join(home, ".antigravity-hub-server", "bin", "2.34.0-x64", "language_server")
            newer = os.path.join(home, ".antigravity-hub-server", "bin", "2.43.1-x64", "language_server")
            for p, stamp in ((older, 100), (newer, 200)):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(b"x")
                os.utime(p, (stamp, stamp))
            found = discovery.find_ssh_server_binaries(home)
            self.assertEqual(found, [newer, older])


if __name__ == "__main__":
    unittest.main()
