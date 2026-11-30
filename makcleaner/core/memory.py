"""RAM optimizer and live system stats (RAM, CPU, disks) via the Win32 API – no extra packages."""
from __future__ import annotations

import ctypes
import os
import shutil
import string
import time
from dataclasses import dataclass

from .utils import IS_WINDOWS, is_admin

if IS_WINDOWS:
    from ctypes import wintypes as _wt
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    # Explicit signatures: HANDLEs are 64-bit on x64 and must not be truncated to int.
    _k32.OpenProcess.restype = _wt.HANDLE
    _k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.GetCurrentProcess.restype = _wt.HANDLE
    _k32.QueryFullProcessImageNameW.argtypes = [_wt.HANDLE, _wt.DWORD, _wt.LPWSTR, ctypes.POINTER(_wt.DWORD)]
    _psapi.EmptyWorkingSet.argtypes = [_wt.HANDLE]
    _psapi.GetProcessMemoryInfo.argtypes = [_wt.HANDLE, ctypes.c_void_p, _wt.DWORD]
    _adv.OpenProcessToken.argtypes = [_wt.HANDLE, _wt.DWORD, ctypes.POINTER(_wt.HANDLE)]
    _adv.LookupPrivilegeValueW.argtypes = [_wt.LPCWSTR, _wt.LPCWSTR, ctypes.c_void_p]
    _adv.AdjustTokenPrivileges.argtypes = [_wt.HANDLE, _wt.BOOL, ctypes.c_void_p, _wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]


@dataclass
class MemoryStatus:
    total: int
    available: int

    @property
    def used(self) -> int:
        return self.total - self.available

    @property
    def percent(self) -> float:
        return 100.0 * self.used / self.total if self.total else 0.0


def memory_status() -> MemoryStatus:
    if IS_WINDOWS:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(st)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))  # type: ignore[attr-defined]
        return MemoryStatus(st.ullTotalPhys, st.ullAvailPhys)
    # Linux fallback (used by tests / development).
    info = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) * 1024
    except OSError:
        return MemoryStatus(0, 0)
    return MemoryStatus(info.get("MemTotal", 0), info.get("MemAvailable", 0))


class CpuMeter:
    """CPU usage % between two calls (GetSystemTimes on Windows, /proc/stat on Linux)."""

    def __init__(self) -> None:
        self._last = self._times()

    @staticmethod
    def _times() -> tuple[int, int]:
        if IS_WINDOWS:
            idle, kernel, user = (ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong())
            ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))  # type: ignore[attr-defined]
            return idle.value, kernel.value + user.value  # kernel time includes idle
        try:
            with open("/proc/stat") as f:
                vals = [int(x) for x in f.readline().split()[1:]]
            return vals[3] + vals[4], sum(vals)
        except OSError:
            return 0, 0

    def percent(self) -> float:
        idle, total = self._times()
        d_idle, d_total = idle - self._last[0], total - self._last[1]
        self._last = (idle, total)
        if d_total <= 0:
            return 0.0
        return max(0.0, min(100.0, 100.0 * (1 - d_idle / d_total)))


def drives() -> list[tuple[str, int, int]]:
    """[(drive, total_bytes, free_bytes)] for fixed drives."""
    out = []
    if IS_WINDOWS:
        mask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
        for i, letter in enumerate(string.ascii_uppercase):
            if not mask & (1 << i):
                continue
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) != 3:  # DRIVE_FIXED  # type: ignore[attr-defined]
                continue
            try:
                u = shutil.disk_usage(root)
                out.append((root, u.total, u.free))
            except OSError:
                pass
    else:
        u = shutil.disk_usage("/")
        out.append(("/", u.total, u.free))
    return out


def list_processes() -> list[tuple[int, str, int]]:
    """[(pid, name, working_set_bytes)] sorted by memory, biggest first."""
    if not IS_WINDOWS:
        procs = []
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/status") as f:
                    data = dict(l.split(":", 1) for l in f if ":" in l)
                rss = int(data.get("VmRSS", "0 kB").split()[0]) * 1024
                procs.append((int(pid), data.get("Name", "?").strip(), rss))
            except (OSError, ValueError):
                continue
        return sorted(procs, key=lambda p: -p[2])

    from ctypes import wintypes
    psapi, kernel32 = _psapi, _k32

    class PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

    pids = (wintypes.DWORD * 4096)()
    needed = wintypes.DWORD()
    psapi.EnumProcesses(ctypes.byref(pids), ctypes.sizeof(pids), ctypes.byref(needed))
    out = []
    for pid in pids[: needed.value // ctypes.sizeof(wintypes.DWORD)]:
        h = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)  # QUERY_LIMITED_INFORMATION | VM_READ
        if not h:
            h = kernel32.OpenProcess(0x1000, False, pid)
        if not h:
            continue
        try:
            pmc = PMC()
            pmc.cb = ctypes.sizeof(pmc)
            buf = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(260)
            name = "?"
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                name = os.path.basename(buf.value)
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                out.append((int(pid), name, int(pmc.WorkingSetSize)))
        finally:
            kernel32.CloseHandle(h)
    return sorted(out, key=lambda p: -p[2])


def _enable_privilege(name: str) -> bool:
    from ctypes import wintypes
    advapi32, kernel32 = _adv, _k32

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Luid", LUID), ("Attributes", wintypes.DWORD)]

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)):
        return False
    try:
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount, tp.Attributes = 1, 0x2  # SE_PRIVILEGE_ENABLED
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(tp.Luid)):
            return False
        advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        return ctypes.get_last_error() == 0
    finally:
        kernel32.CloseHandle(token)


def optimize_ram(purge_standby: bool = True) -> dict:
    """Trim every process's working set and (as admin) purge the standby list.

    Programs keep running; Windows pages back in what they actually use. This is what
    tools like RAMMap / ISLC do, but safely through documented APIs.
    """
    before = memory_status()
    trimmed = 0
    standby = False
    if IS_WINDOWS:
        psapi, kernel32 = _psapi, _k32
        _enable_privilege("SeDebugPrivilege")
        for pid, _name, _ws in list_processes():
            h = kernel32.OpenProcess(0x0100 | 0x1000, False, pid)  # SET_QUOTA | QUERY_LIMITED_INFORMATION
            if h:
                if psapi.EmptyWorkingSet(h):
                    trimmed += 1
                kernel32.CloseHandle(h)
        if purge_standby and is_admin() and _enable_privilege("SeProfileSingleProcessPrivilege"):
            # NtSetSystemInformation(SystemMemoryListInformation=80, MemoryPurgeStandbyList=4)
            cmd = ctypes.c_int(4)
            ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
            standby = ntdll.NtSetSystemInformation(80, ctypes.byref(cmd), ctypes.sizeof(cmd)) == 0
        time.sleep(0.8)
    after = memory_status()
    return {"before": before, "after": after, "freed": max(0, after.available - before.available),
            "processes": trimmed, "standby_purged": standby}
