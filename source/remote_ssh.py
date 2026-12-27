#!/usr/bin/env python3
"""Patch the Antigravity language server that runs on an SSH remote host.

The desktop app does not use the local ``language_server`` for SSH windows:
its bootstrap script downloads a Linux ``language_server`` into
``~/.antigravity-hub-server/bin/<version>-<arch>/language_server`` on the
remote host and runs it there. Patching only the local app therefore leaves
the remote auth/region gates untouched.

This helper streams that binary from the remote host (gzip-compressed) to a
local temp file, scans it with the same gates as the local patcher, then backs
up the remote binary and applies only the few changed bytes with ``dd`` after
stopping the running remote server. No Python is required on the remote host.

Usage:
    python source/remote_ssh.py status <host> [--path REMOTE_PATH]
    python source/remote_ssh.py patch  <host> [--path REMOTE_PATH] [--yes]

<host> is anything OpenSSH accepts (an ~/.ssh/config alias or user@hostname).
Reconnect / reopen the SSH window in Antigravity after patching so the remote
server restarts from the patched binary. The original is kept next to it as
``language_server.agybak``.
"""

import argparse
import gzip
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from patcher.manager.discovery import find_manager_binary, get_antigravity_version
from patcher.manager.patcher import (
    BAK_EXT,
    MANAGER_GATES,
    ManagerGateSet,
)
from patcher.utils.atomic import apply_patches_to_data

REMOTE_ROOT = "~/.antigravity-hub-server/bin"
SSH_OPTS = ["-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"]


def _ssh_cmd(ssh_bin, host, remote_command):
    return [ssh_bin, *SSH_OPTS, host, remote_command]


def _run_remote_script(ssh_bin, host, script):
    """Run a POSIX sh script on the host via stdin and return stdout."""
    proc = subprocess.run(
        _ssh_cmd(ssh_bin, host, "sh -s"),
        input=script.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"SSH command failed on {host}: {detail or f'rc={proc.returncode}'}")
    return proc.stdout.decode("utf-8", "replace")


def _detect_script(path_override=""):
    arch_line = "printf 'ARCH=%s\\n' \"$(uname -m 2>/dev/null || true)\"\n"
    if path_override:
        return (
            "set -e\n"
            + arch_line
            + f"T={shlex.quote(path_override)}\n"
            "[ -f \"$T\" ] || { echo 'missing target' >&2; exit 2; }\n"
            "printf 'TARGET=%s\\n' \"$T\"\n"
        )
    return (
        "set -e\n"
        + arch_line
        + f"for f in \"$HOME\"/{REMOTE_ROOT[2:]}/*/language_server; do\n"
        "  [ -f \"$f\" ] || continue\n"
        "  printf 'CAND=%s\\n' \"$f\"\n"
        "done\n"
    )


def _parse_version_dir(path):
    """Extract (2, 43, 1) from '.../2.43.1-x64/language_server'."""
    parent = os.path.basename(os.path.dirname(path))
    m = re.match(r"(\d+(?:\.\d+)*)", parent)
    return tuple(int(part) for part in m.group(1).split(".")) if m else ()


def _norm_remote_arch(machine):
    machine = (machine or "").lower()
    if machine in ("x86_64", "amd64"):
        return "x64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    return ""


def select_remote_target(candidates, version=None, remote_arch=None):
    """Pick the server install the desktop app is most likely to run."""
    if not candidates:
        raise LookupError(
            f"no Antigravity SSH server found under {REMOTE_ROOT}. "
            "Connect to this host from Antigravity once so it downloads the server."
        )
    arch = _norm_remote_arch(remote_arch)
    if arch:
        same_arch = [
            p for p in candidates
            if os.path.basename(os.path.dirname(p)).endswith(f"-{arch}")
        ]
        if same_arch:
            candidates = same_arch
    if version:
        prefix = f"{version}-"
        matching = [p for p in candidates if os.path.basename(os.path.dirname(p)).startswith(prefix)]
        if matching:
            return max(matching, key=lambda p: (_parse_version_dir(p), p))
    return max(candidates, key=lambda p: (_parse_version_dir(p), p))


def detect_remote_target(ssh_bin, host, path_override="", version=None):
    out = _run_remote_script(ssh_bin, host, _detect_script(path_override))
    candidates = []
    remote_arch = ""
    for line in out.splitlines():
        if line.startswith("TARGET="):
            return line[len("TARGET="):]
        if line.startswith("CAND="):
            candidates.append(line[len("CAND="):])
        elif line.startswith("ARCH="):
            remote_arch = line[len("ARCH="):]
    target = select_remote_target(candidates, version, remote_arch)
    if version and not os.path.basename(os.path.dirname(target)).startswith(f"{version}-"):
        print(
            f"  [!] remote server {os.path.basename(os.path.dirname(target))} "
            f"does not match local Antigravity {version}; using newest install",
            file=sys.stderr,
        )
    return target


def _running_pids_script(target):
    return (
        f"T={shlex.quote(target)}\n"
        "for e in /proc/[0-9]*/exe; do\n"
        "  t=$(readlink \"$e\" 2>/dev/null || true)\n"
        "  [ \"$t\" = \"$T\" ] || continue\n"
        "  printf '%s ' \"${e#/proc/}\" | cut -d/ -f1\n"
        "done\n"
    )


def remote_running_pids(ssh_bin, host, target):
    out = _run_remote_script(ssh_bin, host, _running_pids_script(target))
    return [int(p) for p in out.split() if p.isdigit()]


def download_remote_binary(ssh_bin, host, target, dest):
    """Stream the remote binary through gzip into ``dest``."""
    cmd = _ssh_cmd(ssh_bin, host, "gzip -1 -c " + shlex.quote(target))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with gzip.GzipFile(fileobj=proc.stdout) as gz, open(dest, "wb") as out:
            while True:
                chunk = gz.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
    finally:
        proc.stdout.close()
    err = proc.stderr.read().decode("utf-8", "replace").strip()
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"could not read {target} on {host}: {err or f'ssh rc={rc}'}")


def _octal_escape(data):
    return "".join("\\%03o" % byte for byte in data)


def build_apply_script(target, backup, edits, expected_sha):
    """POSIX sh that backs up, stops the server, writes the edits and verifies."""
    q = shlex.quote
    writes = " && ".join(
        f"printf '{_octal_escape(fix)}' | dd of={q(target)} bs=1 seek={offset} conv=notrunc 2>/dev/null"
        for offset, fix in edits
    )
    return f"""set -e
T={q(target)}
B={q(backup)}
[ -e "$B" ] || cp -p -- "$T" "$B"
pids=$(for e in /proc/[0-9]*/exe; do
  t=$(readlink "$e" 2>/dev/null || true)
  if [ "$t" = "$T" ]; then printf '%s\\n' "${{e#/proc/}}" | cut -d/ -f1; fi
done)
if [ -n "$pids" ]; then
  kill -TERM $pids 2>/dev/null || true
  i=0
  while [ "$i" -lt 15 ]; do
    alive=
    for p in $pids; do kill -0 "$p" 2>/dev/null && alive=1; done
    [ -z "$alive" ] && break
    i=$((i + 1)); sleep 1
  done
  if [ -n "$alive" ]; then kill -KILL $pids 2>/dev/null || true; sleep 1; fi
fi
if ! {{ {writes}; }}; then
  cp -p -- "$B" "$T"
  echo "PATCH_FAILED" >&2
  exit 3
fi
got=$(sha256sum -- "$T" | awk '{{print $1}}')
if [ "$got" != "{expected_sha}" ]; then
  cp -p -- "$B" "$T"
  echo "VERIFY_FAILED got=$got" >&2
  exit 4
fi
printf 'PATCHED %s\\n' "$got"
"""


def _local_version():
    path = find_manager_binary()
    if not path:
        return None
    return get_antigravity_version(path)


def _scan_local(path):
    with open(path, "rb") as f:
        data = f.read()
    entries = MANAGER_GATES.resolve(data)
    return data, entries


def cmd_status(args):
    target = detect_remote_target(args.ssh_bin, args.host, args.path or "", args.version or _local_version())
    print(f"  remote target: {target}")
    pids = remote_running_pids(args.ssh_bin, args.host, target)
    print(f"  remote server: {'running (pid ' + ', '.join(map(str, pids)) + ')' if pids else 'not running'}")
    with tempfile.TemporaryDirectory(prefix="ag-remote-") as tmp:
        local = os.path.join(tmp, "language_server")
        download_remote_binary(args.ssh_bin, args.host, target, local)
        try:
            _, entries = _scan_local(local)
        except LookupError as exc:
            print(f"  [!] {exc}")
            return 1
    for state, offset, spec in entries:
        print(f"  [{state}] {spec.desc} @ 0x{offset:x}")
    print(f"  state: {ManagerGateSet.state(entries)}")
    return 0


def cmd_patch(args):
    version = args.version or _local_version()
    target = detect_remote_target(args.ssh_bin, args.host, args.path or "", version)
    print(f"  remote target: {target}")
    with tempfile.TemporaryDirectory(prefix="ag-remote-") as tmp:
        local = os.path.join(tmp, "language_server")
        download_remote_binary(args.ssh_bin, args.host, target, local)
        try:
            data, entries = _scan_local(local)
        except LookupError as exc:
            print(f"  [!] {exc}")
            return 1
        state = ManagerGateSet.state(entries)
        for st, offset, spec in entries:
            print(f"  [{st}] {spec.desc} @ 0x{offset:x}")
        if state == "patched":
            print("  already patched — nothing to do")
            return 0
        edits = []
        pending = ManagerGateSet.pending_edits(entries)
        for offset, spec in pending:
            fix = getattr(spec, "fix", b"")
            if not fix:
                print(f"  [!] no fix bytes for {spec.desc}")
                return 1
            edits.append((offset, fix))
        patched = bytes(apply_patches_to_data(bytearray(data), pending))
        expected_sha = hashlib.sha256(patched).hexdigest()
        # Local self-check before touching the remote host.
        check_entries = MANAGER_GATES.resolve(patched)
        if ManagerGateSet.state(check_entries) != "patched":
            print("  [!] local self-check failed after applying edits")
            return 1

    backup = target + BAK_EXT
    pids = remote_running_pids(args.ssh_bin, args.host, target)
    print(f"  remote server: {'running (pid ' + ', '.join(map(str, pids)) + ')' if pids else 'not running'}")
    if not args.yes:
        print("  The remote server will be stopped; open Antigravity SSH windows will disconnect.")
        if not sys.stdin.isatty():
            print("  [!] non-interactive input: pass --yes to confirm")
            return 2
        answer = input("  Apply patch on the remote host? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("  cancelled")
            return 2
    script = build_apply_script(target, backup, edits, expected_sha)
    out = _run_remote_script(args.ssh_bin, args.host, script)
    print("  " + out.strip())
    print(f"  backup kept: {backup}")
    print("  reconnect to this host from Antigravity to restart the patched server")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Patch the Antigravity language_server running on an SSH remote host.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("status", "scan the remote server without changing it"),
                            ("patch", "patch the remote server (stops it and verifies the result)")):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("host", help="SSH destination (ssh config alias or user@host)")
        sp.add_argument("--path", help="explicit remote language_server path")
        sp.add_argument("--version", help="preferred remote server version (default: local app version)")
        sp.add_argument("--ssh-bin", default=os.environ.get("ANTIGRAVITY_SSH_BIN", "ssh"),
                        help="ssh executable (default: ssh or $ANTIGRAVITY_SSH_BIN)")
        if name == "patch":
            sp.add_argument("--yes", "-y", action="store_true", help="apply without confirmation prompt")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "status":
            return cmd_status(args)
        return cmd_patch(args)
    except (LookupError, RuntimeError, OSError, EOFError) as exc:
        print(f"  [!] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
