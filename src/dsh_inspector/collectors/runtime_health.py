"""Collector 4: Process liveness, heartbeat state, and scrubbed recent logs."""

from __future__ import annotations

import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

from dsh_inspector.collectors.response import InvalidParameterError
from dsh_inspector.collectors.topology import parse_structured_file
from dsh_inspector.profile import DshProfile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError
from dsh_inspector.sanitizer import sanitize_data, sanitize_log_line, sanitize_text

_LEVEL_RANK: dict[str, int] = {
    "DEBUG": 10,
    "INFO": 20,
    "WARN": 30,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
    "FATAL": 50,
}

_LOG_LINE_LEVEL_RE = re.compile(
    r"(?:^|\s|\[)(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)(?:\s|\]|:|$)",
    re.IGNORECASE,
)

# Strip private chat/message/prompt keys from heartbeat/schedule state files before returning.
_FORBIDDEN_HEARTBEAT_KEYS: tuple[str, ...] = (
    "message",
    "messages",
    "chat",
    "conversation",
    "prompt",
    "content",
    "body",
    "transcript",
    "dialog",
    "history",
    "reply",
)


def _normalize_level(level: str) -> tuple[str, int]:
    norm = level.strip().upper()
    if norm == "WARNING":
        norm = "WARN"
    if norm not in {"ERROR", "WARN", "INFO"}:
        raise InvalidParameterError(
            f"Invalid level {level!r}; expected 'ERROR', 'WARN', or 'INFO'."
        )
    return norm, _LEVEL_RANK[norm]


def _clamp_lines(lines: int, warnings: list[str]) -> int:
    if lines < 1:
        warnings.append(f"Requested lines={lines} clamped to minimum 1.")
        return 1
    if lines > 200:
        warnings.append(f"Requested lines={lines} clamped to hard maximum 200.")
        return 200
    return lines


def _probe_windows_processes_ctypes(
    keywords: list[str],
    observed_pids: list[int],
) -> list[dict[str, Any]]:
    """Enumerate Windows processes in-process via Win32 Toolhelp32 snapshot (no subprocess/WMI)."""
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
    has_mem_info = hasattr(kernel32, "K32GetProcessMemoryInfo")
    if has_mem_info:
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            wt.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wt.DWORD,
        ]
        kernel32.K32GetProcessMemoryInfo.restype = wt.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(th32cs_snapprocess, 0)
    if not snap or snap == invalid_handle_value:
        return []

    matches: list[dict[str, Any]] = []
    my_pid = os.getpid()
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            if pid != 0 and pid != my_pid:
                exe_name = str(entry.szExeFile)
                exe_lower = exe_name.lower()
                if pid in observed_pids or (
                    any(kw in exe_lower for kw in keywords) and "dsh-inspector" not in exe_lower
                ):
                    mem_mb: float | None = None
                    if has_mem_info:
                        proc_handle = kernel32.OpenProcess(
                            process_query_limited_information,
                            False,
                            pid,
                        )
                        if proc_handle:
                            try:
                                pmc = PROCESS_MEMORY_COUNTERS()
                                pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                                if kernel32.K32GetProcessMemoryInfo(
                                    proc_handle, ctypes.byref(pmc), pmc.cb
                                ):
                                    mem_mb = round(pmc.WorkingSetSize / (1024.0 * 1024.0), 2)
                            finally:
                                kernel32.CloseHandle(proc_handle)
                    matches.append(
                        {
                            "pid": pid,
                            "uptime": "unknown",
                            "memory_mb": mem_mb,
                            "command_hint": sanitize_text(exe_name[:80]),
                        }
                    )
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return matches


def _probe_processes(
    reader: SafeReader,
    profile: DshProfile,
) -> dict[str, Any]:
    keywords = [kw.lower() for kw in profile.runtime.process_keywords if kw.strip()]
    observed_pids: list[int] = []
    for base in reader.roots:
        for pid_pat in profile.runtime.pid_files:
            for pid_path in reader.glob_files(pid_pat, base=base):
                try:
                    raw = reader.read_text(pid_path).strip()
                    if raw.isdigit():
                        observed_pids.append(int(raw))
                except Exception:
                    continue

    matches: list[dict[str, Any]] = []
    system = platform.system().lower()
    if system != "windows":
        try:
            completed = subprocess.run(
                ["ps", "-axo", "pid,etime,rss,command"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            if completed.returncode == 0:
                my_pid = os.getpid()
                for line in completed.stdout.splitlines()[1:]:
                    parts = line.strip().split(None, 3)
                    if len(parts) < 4 or not parts[0].isdigit():
                        continue
                    pid = int(parts[0])
                    if pid == my_pid:
                        continue
                    cmd_lower = parts[3].lower()
                    if pid in observed_pids or (
                        any(kw in cmd_lower for kw in keywords) and "dsh-inspector" not in cmd_lower
                    ):
                        rss_kb = int(parts[2]) if parts[2].isdigit() else None
                        matches.append(
                            {
                                "pid": pid,
                                "uptime": parts[1],
                                "memory_mb": round(rss_kb / 1024.0, 2) if rss_kb is not None else None,
                                "command_hint": sanitize_text(parts[3][:120]),
                            }
                        )
        except (OSError, subprocess.SubprocessError):
            return {"status": "unknown", "processes": []}
    else:
        try:
            matches = _probe_windows_processes_ctypes(keywords, observed_pids)
        except Exception:
            return {"status": "unknown", "processes": []}

    if matches:
        return {"status": "running", "processes": matches[:10]}
    return {"status": "unknown", "processes": []}


def _strip_chat_keys(obj: Any) -> tuple[Any, int]:
    stripped = 0
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            k_lower = str(k).lower()
            if any(tag in k_lower for tag in _FORBIDDEN_HEARTBEAT_KEYS):
                stripped += 1
                continue
            cleaned_v, child_stripped = _strip_chat_keys(v)
            stripped += child_stripped
            out[k] = cleaned_v
        return out, stripped
    if isinstance(obj, list):
        items: list[Any] = []
        for item in obj:
            cleaned_item, child_stripped = _strip_chat_keys(item)
            stripped += child_stripped
            items.append(cleaned_item)
        return items, stripped
    return obj, stripped


def _collect_heartbeats(
    reader: SafeReader,
    profile: DshProfile,
    warnings: list[str],
) -> list[dict[str, Any]]:
    seen: set[Path] = set()
    items: list[dict[str, Any]] = []
    for base in reader.roots:
        for pattern in profile.runtime.heartbeat_globs:
            for hb_path in reader.glob_files(pattern, base=base):
                if hb_path in seen:
                    continue
                seen.add(hb_path)
                try:
                    raw = parse_structured_file(reader, hb_path)
                except SecurityViolationError as exc:
                    warnings.append(f"Blocked heartbeat file: {exc}")
                    continue
                except Exception as exc:
                    warnings.append(
                        f"Failed to parse heartbeat file {reader.relative_posix(hb_path)}: {exc}"
                    )
                    continue
                if raw is None:
                    continue
                filtered, stripped_count = _strip_chat_keys(raw)
                items.append(
                    {
                        "file": reader.relative_posix(hb_path),
                        "stripped_chat_fields": stripped_count,
                        "status": sanitize_data(filtered),
                    }
                )
    return items


def _group_and_filter_log_lines(
    raw_lines: list[str],
    min_rank: int,
) -> list[dict[str, Any]]:
    """Group multi-line tracebacks with their parent log entry and filter by severity."""
    records: list[dict[str, Any]] = []
    current_lines: list[str] = []
    current_level = "INFO"
    current_rank = _LEVEL_RANK["INFO"]

    def _flush() -> None:
        if not current_lines:
            return
        if current_rank >= min_rank:
            scrubbed = [sanitize_log_line(line) for line in current_lines]
            records.append(
                {
                    "level": current_level,
                    "lines": scrubbed,
                }
            )

    for line in raw_lines:
        match = _LOG_LINE_LEVEL_RE.search(line)
        is_new_entry = bool(match) and (
            re.match(r"^\d{4}-\d{2}-\d{2}", line) is not None
            or re.match(r"^(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b", line, re.IGNORECASE) is not None
            or re.match(r"^\[", line) is not None
        )
        if is_new_entry and match:
            _flush()
            lvl = match.group(1).upper()
            if lvl == "WARNING":
                lvl = "WARN"
            current_level = lvl
            current_rank = _LEVEL_RANK.get(lvl, 20)
            current_lines = [line]
        else:
            if not current_lines:
                current_level = "INFO"
                current_rank = _LEVEL_RANK["INFO"]
            current_lines.append(line)

    _flush()
    return records


def _collect_logs(
    reader: SafeReader,
    profile: DshProfile,
    max_lines: int,
    min_rank: int,
    warnings: list[str],
) -> tuple[list[str], list[dict[str, Any]]]:
    sources: list[str] = []
    seen: set[Path] = set()
    all_scrubbed_lines: list[dict[str, Any]] = []

    # Check data_dir first, then dsh_root (deduplicated).
    ordered_roots = (
        (reader.data_dir, reader.dsh_root)
        if reader.data_dir != reader.dsh_root
        else (reader.dsh_root,)
    )
    for base in ordered_roots:
        for pattern in profile.runtime.log_globs:
            for log_path in reader.glob_files(pattern, base=base):
                if log_path in seen:
                    continue
                seen.add(log_path)
                rel_posix = reader.relative_posix(log_path)
                sources.append(rel_posix)
                try:
                    tail = reader.read_tail_lines(log_path, max_lines=max(400, max_lines * 4))
                except SecurityViolationError as exc:
                    warnings.append(f"Blocked log file: {exc}")
                    continue
                except Exception as exc:
                    warnings.append(f"Failed to read log file {rel_posix}: {exc}")
                    continue

                grouped = _group_and_filter_log_lines(tail, min_rank=min_rank)
                for rec in grouped:
                    for scrubbed_line in rec["lines"]:
                        all_scrubbed_lines.append(
                            {
                                "source": rel_posix,
                                "level": rec["level"],
                                "message": scrubbed_line,
                            }
                        )

    return sources, all_scrubbed_lines[-max_lines:]


def collect_runtime_health(
    reader: SafeReader,
    profile: DshProfile,
    lines: int = 50,
    level: str = "WARN",
) -> tuple[dict[str, Any], list[str]]:
    """Collect process liveness, heartbeat snapshots, and scrubbed log entries."""
    warnings: list[str] = []
    norm_level, min_rank = _normalize_level(level)
    safe_lines = _clamp_lines(lines, warnings)

    process_info = _probe_processes(reader, profile)
    heartbeats = _collect_heartbeats(reader, profile, warnings)
    log_sources, log_entries = _collect_logs(reader, profile, safe_lines, min_rank, warnings)

    if not log_sources:
        warnings.append("No log files matched runtime.log_globs.")

    data: dict[str, Any] = {
        "process": process_info,
        "heartbeats": heartbeats,
        "logs": {
            "level": norm_level,
            "requested_lines": safe_lines,
            "returned_lines": len(log_entries),
            "sources": log_sources,
            "entries": log_entries,
        },
    }
    return data, warnings
