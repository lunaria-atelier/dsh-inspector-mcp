"""Trusted process identification (P0-3 & OQ-05): zero argv, command_hint, or environ."""

from __future__ import annotations

import os
import platform
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from dsh_inspector.contracts.common import EvidenceRef, SafeDiagnostic
from dsh_inspector.contracts.config_models import CollectorProfileConfig
from dsh_inspector.contracts.snapshot import ProcessesHealthInfo, ProcessRecord
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError

CommandRunner = Callable[[list[str]], tuple[int, str]]

_SCRUBBED_ENV: dict[str, str] = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    "LC_ALL": "C",
}
_LAUNCHD_PID_RE = re.compile(r'"PID"\s*=\s*(\d+)\s*;')
_SAFE_PROC_NAME_CLEAN_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ETIME_RE = re.compile(r"^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$")


def _default_command_runner(cmd: list[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=3,
            check=False,
            env=_SCRUBBED_ENV,
        )
        return completed.returncode, completed.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _sanitize_process_name(raw_name: str) -> str:
    base = raw_name.strip().replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _SAFE_PROC_NAME_CLEAN_RE.sub("", base)[:64]
    return cleaned if cleaned else "unknown"


def _parse_etime_seconds(raw_etime: str) -> int | None:
    match = _ETIME_RE.fullmatch(raw_etime.strip())
    if match is None:
        return None
    days = int(match.group(1)) if match.group(1) else 0
    hours = int(match.group(2)) if match.group(2) else 0
    minutes = int(match.group(3))
    seconds = int(match.group(4))
    return days * 86400 + hours * 3600 + minutes * 60 + seconds


def _is_ascii_digits(raw: str) -> bool:
    return bool(raw) and raw.isascii() and raw.isdigit()


def _is_reserved_pid(pid: int, proc_name: str, eff_platform: str) -> bool:
    if pid <= 1:
        return True
    if eff_platform == "win32":
        if pid in (0, 4):
            return True
        if proc_name.strip().lower() in {"system", "registry", "idle"}:
            return True
    return False


def _parse_launchctl_pid(stdout: str) -> int | None:
    match = _LAUNCHD_PID_RE.search(stdout)
    if match:
        pid = int(match.group(1))
        return pid if pid > 1 else None
    for line in stdout.splitlines():
        parts = line.strip().split("\t")
        if len(parts) >= 2 and _is_ascii_digits(parts[0]):
            pid = int(parts[0])
            return pid if pid > 1 else None
    return None


def _parse_systemd_show(stdout: str) -> tuple[bool, int | None]:
    props: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    if "SubState" not in props:
        return False, None
    if props.get("SubState") != "running":
        return True, None
    raw_pid = props.get("MainPID", "")
    if _is_ascii_digits(raw_pid):
        pid = int(raw_pid)
        return True, (pid if pid > 1 else None)
    return True, None


def _query_posix_pid_stats(
    pid: int,
    runner: CommandRunner,
) -> tuple[str, int | None, float | None] | None:
    """Query ONLY comm, etime, and rss for a single verified PID (never command/args)."""
    rc, out = runner(["ps", "-p", str(pid), "-o", "comm=,etime=,rss="])
    if rc != 0:
        return None
    line = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
    if not line:
        return None
    parts = line.split()
    if len(parts) < 3:
        return None
    rss_raw = parts[-1]
    etime_raw = parts[-2]
    comm_raw = " ".join(parts[:-2])
    proc_name = _sanitize_process_name(comm_raw)
    uptime = _parse_etime_seconds(etime_raw)
    rss_mb = round(int(rss_raw) / 1024.0, 2) if _is_ascii_digits(rss_raw) else None
    return proc_name, uptime, rss_mb


def _query_windows_pid_stats(pid: int) -> tuple[str, int | None, float | None] | None:
    """Query ONLY exe basename and working set memory via Win32 APIs (never command line)."""
    if os.name != "nt":
        return None
    import ctypes
    import ctypes.wintypes as wt

    th32cs_snapprocess = 0x00000002
    invalid_handle_value = ctypes.c_void_p(-1).value
    process_query_limited_information = 0x1000

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", wt.LONG),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wt.DWORD),
            ("PageFaultCount", wt.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wt.DWORD),
            ("dwHighDateTime", wt.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wt.BOOL
    kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.GetProcessTimes.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wt.BOOL
    has_mem_info = hasattr(kernel32, "K32GetProcessMemoryInfo")
    if has_mem_info:
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            wt.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wt.DWORD,
        ]
        kernel32.K32GetProcessMemoryInfo.restype = wt.BOOL

    win_to_unix_epoch_100ns = 116_444_736_000_000_000
    snap = kernel32.CreateToolhelp32Snapshot(th32cs_snapprocess, 0)
    if not snap or snap == invalid_handle_value:
        return None
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if int(entry.th32ProcessID) == pid:
                proc_name = _sanitize_process_name(str(entry.szExeFile))
                handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
                if not handle:
                    return None
                try:
                    ft_create = FILETIME()
                    ft_exit = FILETIME()
                    ft_kernel = FILETIME()
                    ft_user = FILETIME()
                    if not kernel32.GetProcessTimes(
                        handle,
                        ctypes.byref(ft_create),
                        ctypes.byref(ft_exit),
                        ctypes.byref(ft_kernel),
                        ctypes.byref(ft_user),
                    ):
                        return None
                    create_ticks = (int(ft_create.dwHighDateTime) << 32) | int(ft_create.dwLowDateTime)
                    if create_ticks <= win_to_unix_epoch_100ns:
                        return None
                    created_unix = (create_ticks - win_to_unix_epoch_100ns) / 10_000_000.0
                    uptime_s = max(0, int(time.time() - created_unix))

                    rss_mb: float | None = None
                    if has_mem_info:
                        pmc = PROCESS_MEMORY_COUNTERS()
                        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                        if kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                            rss_mb = round(pmc.WorkingSetSize / (1024.0 * 1024.0), 2)
                    return proc_name, uptime_s, rss_mb
                finally:
                    kernel32.CloseHandle(handle)
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return None


def _detect_platform_name(override: str | None) -> Literal["darwin", "linux", "win32", "unknown"]:
    raw = (override or platform.system()).strip().lower()
    if raw in ("darwin", "macos"):
        return "darwin"
    if raw == "linux":
        return "linux"
    if raw in ("win32", "windows"):
        return "win32"
    return "unknown"


def probe_trusted_processes(
    config: CollectorProfileConfig,
    reader: SafeReader,
    *,
    platform_name: str | None = None,
    command_runner: CommandRunner | None = None,
) -> tuple[ProcessesHealthInfo, list[EvidenceRef], list[SafeDiagnostic]]:
    """Identify DSH processes solely via configured service units or trusted PID files."""
    if not config.collection_policy.enable_process_probe:
        return (
            ProcessesHealthInfo(
                availability="uncollected",
                match_status="unverifiable",
                items=[],
            ),
            [],
            [],
        )

    eff_platform = _detect_platform_name(platform_name)
    runner = command_runner or _default_command_runner
    has_injected_runner = command_runner is not None

    items: list[ProcessRecord] = []
    evidence: list[EvidenceRef] = []
    diagnostics: list[SafeDiagnostic] = []
    seen_pids: set[int] = set()
    any_checkable_source = False

    # 1. Service unit targets (launchd / systemd). Never expose raw unit_or_label.
    for target in config.collection_policy.process_service_targets:
        if len(items) >= 16:
            break
        pid: int | None = None
        confidence: Literal["launchd_label_verified", "systemd_unit_verified"] | None = None

        if target.manager == "launchd" and (eff_platform == "darwin" or has_injected_runner):
            rc, out = runner(["launchctl", "list", target.unit_or_label])
            if rc in (0, 113):
                any_checkable_source = True
            if rc == 0:
                pid = _parse_launchctl_pid(out)
                confidence = "launchd_label_verified"
        elif target.manager == "systemd" and (eff_platform == "linux" or has_injected_runner):
            rc, out = runner(
                ["systemctl", "show", "--property=LoadState,SubState,MainPID", target.unit_or_label]
            )
            if rc == 0:
                has_substate, parsed_pid = _parse_systemd_show(out)
                if has_substate:
                    any_checkable_source = True
                    pid = parsed_pid
                    confidence = "systemd_unit_verified"
        else:
            continue

        if pid is None or confidence is None or pid in seen_pids:
            continue
        stats = _query_posix_pid_stats(pid, runner)
        if stats is None:
            continue
        proc_name, uptime_s, rss_mb = stats
        if _is_reserved_pid(pid, proc_name, eff_platform):
            continue
        items.append(
            ProcessRecord(
                pid=pid,
                process_name=proc_name,
                service_unit=target.service_alias,
                uptime_seconds=uptime_s,
                rss_mb=rss_mb,
                identity_confidence=confidence,
            )
        )
        seen_pids.add(pid)
        evidence.append(
            EvidenceRef(
                root_alias="$OS_PROC",
                relative_path=f"service-units/{target.service_alias}",
            )
        )

    # 2. Trusted PID files on non-$DSH_HOME roots.
    pid_globs = config.collection_policy.pid_file_globs
    if pid_globs:
        non_home_roots: list[Path] = []
        for alias in ("$DSH_PROFILE", "$DSH_INSTALL", "$DSH_WORKSPACE"):
            for r in reader.named_roots.get(alias, ()):
                if r not in non_home_roots:
                    non_home_roots.append(r)

        seen_pid_files: set[Path] = set()
        for base in non_home_roots:
            for pattern in pid_globs:
                for pid_path in reader.glob_files(pattern, base=base):
                    if len(items) >= 16 or pid_path in seen_pid_files:
                        continue
                    seen_pid_files.add(pid_path)
                    any_checkable_source = True
                    try:
                        raw = reader.read_text(pid_path, base=base).strip()
                    except (SecurityViolationError, OSError, ValueError):
                        continue
                    if not _is_ascii_digits(raw):
                        continue
                    pid = int(raw)
                    if pid <= 1 or pid in seen_pids:
                        continue

                    pid_file_age_seconds: float | None = None
                    try:
                        pid_file_age_seconds = max(0.0, time.time() - os.lstat(pid_path).st_mtime)
                    except OSError:
                        pid_file_age_seconds = None

                    if eff_platform in ("darwin", "linux") or has_injected_runner:
                        stats = _query_posix_pid_stats(pid, runner)
                    elif eff_platform == "win32":
                        stats = _query_windows_pid_stats(pid)
                    else:
                        stats = None

                    if stats is None:
                        continue
                    proc_name, uptime_s, rss_mb = stats
                    if _is_reserved_pid(pid, proc_name, eff_platform):
                        continue
                    if (
                        uptime_s is not None
                        and pid_file_age_seconds is not None
                        and (uptime_s + 5.0) < pid_file_age_seconds
                    ):
                        continue
                    items.append(
                        ProcessRecord(
                            pid=pid,
                            process_name=proc_name,
                            service_unit=None,
                            uptime_seconds=uptime_s,
                            rss_mb=rss_mb,
                            identity_confidence="pid_file_verified",
                        )
                    )
                    seen_pids.add(pid)
                    try:
                        alias, rel = reader.resolve_logical_ref(pid_path)
                        evidence.append(EvidenceRef(root_alias=alias, relative_path=rel))  # type: ignore[arg-type]
                    except SecurityViolationError:
                        pass

    if items:
        return (
            ProcessesHealthInfo(
                availability="present",
                match_status="verified_running",
                items=items,
            ),
            evidence,
            diagnostics,
        )
    if any_checkable_source:
        return (
            ProcessesHealthInfo(
                availability="empty",
                match_status="not_matched",
                items=[],
            ),
            evidence,
            diagnostics,
        )
    return (
        ProcessesHealthInfo(
            availability="unknown",
            match_status="unverifiable",
            items=[],
        ),
        evidence,
        diagnostics,
    )


__all__ = ["CommandRunner", "probe_trusted_processes"]
