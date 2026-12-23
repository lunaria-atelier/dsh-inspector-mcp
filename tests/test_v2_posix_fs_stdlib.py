"""POSIX/Linux filesystem security tests (stdlib + PyYAML only; runs directly in WSL2 ext4).

Uses unittest.TestCase with zero third-party deps beyond PyYAML so this file runs both
under pytest AND directly via:
    PYTHONPATH=src python3 -m unittest -v tests/test_v2_posix_fs_stdlib.py
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from dsh_inspector.cordis_yaml import CordisYamlError, classify_js_expression, parse_cordis_yaml
from dsh_inspector.safe_reader import (
    BlacklistedPathError,
    PathEscapeError,
    SafeReader,
    SpecialFileError,
    SymlinkNotAllowedError,
)


@unittest.skipUnless(os.name == "posix", "POSIX-only filesystem security checks (run on Linux/macOS)")
class TestPosixSafeReaderSecurity(unittest.TestCase):
    def setUp(self) -> None:
        # Always allocate on native POSIX temp dir (e.g. ext4 /tmp in WSL2).
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="dsh_posix_sec_"))
        self.dsh_home = self.tmp_dir / "dsh_home"
        self.profile_dir = self.dsh_home / "profiles" / "web"
        self.profile_dir.mkdir(parents=True)
        self.outside = self.tmp_dir / "outside_secret.txt"
        self.outside.write_text("CANARY_OUTSIDE_SECRET", encoding="utf-8")

        (self.profile_dir / "package.json").write_text('{"name":"web"}', encoding="utf-8")
        (self.dsh_home / ".credentials.yaml").write_text("token: secret", encoding="utf-8")
        (self.dsh_home / "personas").mkdir()
        (self.dsh_home / "personas" / "private.md").write_text("CANARY_PERSONA", encoding="utf-8")
        self.normal_dir = self.profile_dir / "sub"
        self.normal_dir.mkdir()
        self.normal_file = self.normal_dir / "ok.json"
        self.normal_file.write_text('{"ok": true}', encoding="utf-8")

        self.reader = SafeReader(
            dsh_root=self.profile_dir,
            data_dir=self.dsh_home,
            named_roots={"$DSH_HOME": (self.dsh_home,), "$DSH_PROFILE": (self.profile_dir,)},
            dsh_home_root=self.dsh_home,
            profile_name="web",
            forbid_log_files=True,
            allow_symlinks=False,
        )

    def tearDown(self) -> None:
        for path in self.tmp_dir.rglob("*"):
            try:
                if not path.is_symlink():
                    os.chmod(path, stat.S_IRWXU)
            except OSError:
                pass
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_leaf_symlink_rejected(self) -> None:
        link = self.profile_dir / "leaf_link.json"
        os.symlink(self.outside, link)
        with self.assertRaises(PathEscapeError):
            self.reader.read_text("leaf_link.json", base=self.profile_dir, root_alias="$DSH_PROFILE")

        env_file = self.profile_dir / ".env"
        env_file.write_text("API_KEY=sk-symlinksecret1234567890", encoding="utf-8")
        alias_link = self.profile_dir / "safe_alias.yaml"
        os.symlink(env_file, alias_link)
        with self.assertRaises(BlacklistedPathError):
            self.reader.read_text("safe_alias.yaml", base=self.profile_dir, root_alias="$DSH_PROFILE")
        with self.assertRaises(BlacklistedPathError):
            SafeReader(dsh_root=self.profile_dir).read_text("safe_alias.yaml")

        in_root_link = self.profile_dir / "in_root_link.json"
        os.symlink(self.normal_file, in_root_link)
        # Disallowed even when symlink points inside the same root if swapped at open time.
        swapped = self.profile_dir / "swap_in_root.json"
        swapped.write_text('{"ok": 1}', encoding="utf-8")

        def _swap(resolved: Path) -> None:
            resolved.unlink()
            os.symlink(self.normal_file, resolved)

        self.reader._before_open_hook = _swap
        try:
            with self.assertRaises(SymlinkNotAllowedError):
                self.reader.read_text("swap_in_root.json", base=self.profile_dir, root_alias="$DSH_PROFILE")
        finally:
            self.reader._before_open_hook = None

    def test_intermediate_directory_symlink_rejected_by_dir_fd(self) -> None:
        real_dir = self.profile_dir / "real_target"
        real_dir.mkdir()
        (real_dir / "item.json").write_text('{"v": 1}', encoding="utf-8")

        swap_dir = self.profile_dir / "mid"
        swap_dir.mkdir()
        (swap_dir / "item.json").write_text('{"v": 2}', encoding="utf-8")

        def _swap_dir(resolved: Path) -> None:
            shutil.rmtree(swap_dir)
            os.symlink(real_dir, swap_dir)

        self.reader._before_open_hook = _swap_dir
        try:
            with self.assertRaises(SymlinkNotAllowedError):
                self.reader.read_text("mid/item.json", base=self.profile_dir, root_alias="$DSH_PROFILE")
        finally:
            self.reader._before_open_hook = None

    def test_toctou_swap_to_fifo_rejected_without_blocking(self) -> None:
        target = self.profile_dir / "race.json"
        target.write_text('{"a": 1}', encoding="utf-8")

        def _swap_fifo(resolved: Path) -> None:
            resolved.unlink()
            os.mkfifo(resolved)

        self.reader._before_open_hook = _swap_fifo
        start = time.monotonic()
        try:
            with self.assertRaises(SpecialFileError):
                self.reader.read_text("race.json", base=self.profile_dir, root_alias="$DSH_PROFILE")
        finally:
            self.reader._before_open_hook = None
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0, "FIFO read blocked instead of failing immediately with O_NONBLOCK")

    def test_direct_fifo_rejected_immediately(self) -> None:
        fifo_path = self.profile_dir / "pipe.json"
        os.mkfifo(fifo_path)
        start = time.monotonic()
        with self.assertRaises(SpecialFileError):
            self.reader.read_text("pipe.json", base=self.profile_dir, root_alias="$DSH_PROFILE")
        self.assertLess(time.monotonic() - start, 1.0)

    def test_char_device_rejected_when_reached(self) -> None:
        dev_null = Path("/dev/null")
        if not dev_null.exists():
            self.skipTest("/dev/null unavailable")
        dev_reader = SafeReader(dsh_root=Path("/dev"))
        with self.assertRaises(SpecialFileError):
            dev_reader.read_bytes("null", base=Path("/dev"))

    def test_chmod_0000_raises_permission_error(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Running as root bypasses POSIX DAC chmod 0000 checks")
        locked = self.profile_dir / "locked.json"
        locked.write_text('{"secret": 1}', encoding="utf-8")
        os.chmod(locked, 0o000)
        with self.assertRaises(PermissionError):
            self.reader.read_text("locked.json", base=self.profile_dir, root_alias="$DSH_PROFILE")

    def test_dsh_home_structural_allowlist_and_nested_profile(self) -> None:
        self.assertEqual(
            self.reader.read_text("profiles/web/package.json", root_alias="$DSH_HOME"),
            '{"name":"web"}',
        )
        with self.assertRaises(BlacklistedPathError):
            self.reader.read_text(".credentials.yaml", root_alias="$DSH_HOME")
        with self.assertRaises(BlacklistedPathError):
            self.reader.read_text("personas/private.md", root_alias="$DSH_HOME")
        with self.assertRaises(BlacklistedPathError):
            self.reader.read_text("profiles/other/package.json", root_alias="$DSH_HOME")

        # Profile nested inside $DSH_HOME can still read its own allowed files.
        self.assertIn("ok", self.reader.read_text("sub/ok.json", base=self.profile_dir))

        # Blacklisted profile paths remain blocked.
        bak = self.profile_dir / "cordis.patch.yml.bak-20261221"
        bak.write_text("canary", encoding="utf-8")
        with self.assertRaises(BlacklistedPathError):
            self.reader.read_text("cordis.patch.yml.bak-20261221", base=self.profile_dir)

    def test_cordis_yaml_non_executing_on_posix(self) -> None:
        with self.assertRaises(CordisYamlError):
            parse_cordis_yaml("bad: !!python/object/apply:os.system ['echo pwned']")

        exprs = {
            "homedir_path_helper": "process.getBuiltinModule('os').homedir() + '/x'",
            "builtin_module_accessor": "process.getBuiltinModule('fs')",
            "platform_check": "process.platform === 'linux'",
            "context_check": "ctx.get('profileContext')",
            "path_helper": "path.join(import.meta.dirname, 'a')",
            "opaque": "const s = 'sk-canary1234567890'; s",
        }
        for expected_cls, expr in exprs.items():
            ref = classify_js_expression(expr)
            self.assertEqual(ref["$kind"], "cordis_js_expression")
            self.assertEqual(ref["expression_class"], expected_cls)
            self.assertIs(ref["raw_exposed"], False)
            self.assertNotIn(expr, str(ref))

    def test_posix_readonly_snapshot_dir_and_fchmod_0440(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Running as root bypasses POSIX DAC permission checks")
        snap_dir = self.tmp_dir / "snapshots"
        snap_dir.mkdir(mode=0o750)
        snap_file = snap_dir / "snap_20261223T000000Z_a1b2c3d4e5f6.json"
        fd = os.open(str(snap_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, b'{"ok":true}')
            os.fsync(fd)
            os.fchmod(fd, 0o440)
        finally:
            os.close(fd)
        self.assertEqual(stat.S_IMODE(snap_file.stat().st_mode), 0o440)
        os.chmod(snap_dir, 0o550)
        # Reading succeeds via O_RDONLY | O_NOFOLLOW | O_NONBLOCK.
        rfd = os.open(str(snap_file), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self.assertEqual(os.read(rfd, 64), b'{"ok":true}')
        finally:
            os.close(rfd)
        # Writing or creating a lock file fails with EACCES/EPERM.
        with self.assertRaises(PermissionError):
            os.open(str(snap_file), os.O_WRONLY)
        with self.assertRaises(PermissionError):
            os.open(str(snap_dir / ".snapshot_store.lock"), os.O_RDWR | os.O_CREAT, 0o600)

    def test_posix_flock_contention_and_release_across_processes(self) -> None:
        import fcntl

        lock_file = self.tmp_dir / ".snapshot_store.lock"
        fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            probe = (
                "import fcntl, os, sys\n"
                f"fd = os.open({str(lock_file)!r}, os.O_RDWR)\n"
                "try:\n"
                "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "    sys.exit(0)\n"
                "except BlockingIOError:\n"
                "    sys.exit(42)\n"
                "finally:\n"
                "    os.close(fd)\n"
            )
            res_busy = subprocess.run([sys.executable, "-c", probe], check=False)
            self.assertEqual(res_busy.returncode, 42)
            fcntl.flock(fd, fcntl.LOCK_UN)
            res_free = subprocess.run([sys.executable, "-c", probe], check=False)
            self.assertEqual(res_free.returncode, 0)
        finally:
            os.close(fd)

    def test_posix_systemd_show_and_analyze_templates(self) -> None:
        if not shutil.which("systemctl"):
            self.skipTest("systemctl not available")
        out = subprocess.run(
            ["systemctl", "show", "--property=LoadState,SubState,MainPID", "systemd-journald.service"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if out.returncode == 0:
            self.assertIn("SubState=", out.stdout)
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze not available")
        repo_root = Path(__file__).resolve().parent.parent
        deploy_dir = repo_root / "deploy" / "systemd"
        if not deploy_dir.is_dir():
            self.skipTest("deploy/systemd directory not found")
        stage = self.tmp_dir / "systemd_stage"
        stage.mkdir()
        dummy = self.tmp_dir / "dummy"
        dummy.mkdir()
        for src in sorted(deploy_dir.glob("*")):
            rendered = (
                src.read_text(encoding="utf-8")
                .replace("<DSH_INSTALL_DIR>", str(dummy))
                .replace("<DSH_HOME_DIR>", str(dummy))
                .replace("<PROFILE_NAME>", "web")
                .replace("<DSH_WORKSPACE_DIR>", str(dummy))
                .replace("/opt/dsh-inspector-mcp/.venv/bin/dsh-inspector", "/bin/true")
                .replace("/etc/dsh-inspector/collector_profile.yaml", "/dev/null")
                .replace("/etc/dsh-inspector/mcp_server.yaml", "/dev/null")
                .replace("/etc/dsh-inspector/mcp_server.env", "/dev/null")
            )
            (stage / src.name).write_text(rendered, encoding="utf-8")
        verify = subprocess.run(
            ["systemd-analyze", "verify", *(str(p) for p in sorted(stage.glob("*")))],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        # Note: systemd-analyze verify may emit warnings on nonexistent unprivileged service users
        # (dsh-collector/dsh-mcp), so assert zero fatal syntax/parse errors in unit structure.
        combined = (verify.stdout or "") + "\n" + (verify.stderr or "")
        for bad_marker in ("Invalid syntax", "Failed to parse", "Unknown section"):
            self.assertNotIn(bad_marker, combined)


if __name__ == "__main__":
    unittest.main()
