"""POSIX/Linux filesystem security tests (stdlib + PyYAML only; runs directly in WSL2 ext4).

Uses unittest.TestCase with zero third-party deps beyond PyYAML so this file runs both
under pytest AND directly via:
    PYTHONPATH=src python3 -m unittest -v tests/test_v2_posix_fs_stdlib.py
"""

from __future__ import annotations

import os
import shutil
import stat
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


if __name__ == "__main__":
    unittest.main()
