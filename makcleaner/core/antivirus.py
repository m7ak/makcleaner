"""Virus protection.

Two engines work together:

1. **Microsoft Defender** (built into Windows 10/11) – a real, signature-based antivirus
   that Microsoft updates several times a day. MakCleaner drives it through MpCmdRun.exe
   and PowerShell: status, signature updates, quick/full/custom scans, threat removal.
2. **MakCleaner Scanner** – an extra, fast local scanner: SHA-256 blacklist (extensible),
   EICAR test detection, and heuristics for common malware tricks (double extensions,
   right-to-left filename spoofing, scripts in Startup, hidden executables in Temp, autorun.inf).

Heuristic hits are *suspicious*, not proven malware: they're shown to the user, who decides.
Only blacklist / EICAR matches are marked as confirmed threats.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .utils import IS_WINDOWS, env_path, iter_files, run_hidden

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
                  ".wsf", ".wsh", ".ps1", ".hta", ".msi", ".dll", ".lnk", ".jar", ".cpl"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png",
           ".gif", ".txt", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar"}
SCRIPT_EXT = {".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".hta", ".bat", ".cmd"}
RTLO = "‮"
MAX_HASH_SIZE = 200 * 1024 * 1024  # don't hash files bigger than 200 MB in the quick engine


@dataclass
class Detection:
    path: str
    name: str        # threat / rule name
    severity: str    # "threat" | "suspicious" | "resolved" (already removed by Defender)
    engine: str      # "MakCleaner" | "Defender"
    detail: str = ""


# ---------------------------------------------------------------- MakCleaner Scanner

def load_signatures(extra_file: Path | None = None) -> dict[str, str]:
    """sha256 -> threat name. Ships with a small list; users can add lines to signatures.txt."""
    sigs: dict[str, str] = {}
    files = [Path(__file__).resolve().parent.parent / "data" / "signatures.txt"]
    if extra_file:
        files.append(Path(extra_file))
    for f in files:
        try:
            for line in f.read_text("utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                h, _, name = line.partition(" ")
                if re.fullmatch(r"[0-9a-fA-F]{64}", h):
                    sigs[h.lower()] = name.strip() or "Malware.Generic"
        except OSError:
            continue
    return sigs


def _startup_dirs() -> list[Path]:
    dirs = []
    p = env_path("APPDATA", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    if p:
        dirs.append(p)
    p = env_path("ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
    if p:
        dirs.append(p)
    return [d.resolve() for d in dirs if d.exists()]


def _temp_dirs() -> list[Path]:
    out = []
    for var in ("TEMP", "TMP"):
        p = env_path(var)
        if p and p.exists():
            out.append(p.resolve())
    return out


def _is_hidden(path: str) -> bool:
    if not IS_WINDOWS:
        return os.path.basename(path).startswith(".")
    import ctypes
    attrs = ctypes.windll.kernel32.GetFileAttributesW(path)  # type: ignore[attr-defined]
    return attrs != -1 and bool(attrs & 0x2)


def check_file(path: str, size: int, signatures: dict[str, str],
               startup: list[Path], temps: list[Path]) -> Detection | None:
    """Inspect one file. Returns a Detection or None."""
    name = os.path.basename(path)
    lower = name.lower()
    ext = os.path.splitext(lower)[1]

    # 1. Content checks (blacklist + EICAR) – confirmed threats.
    if size <= MAX_HASH_SIZE and (ext in EXECUTABLE_EXT or size <= 4096 or ext in {".com", ".txt", ""}):
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
                if EICAR in head:
                    return Detection(path, "EICAR-Test-File", "threat", "MakCleaner",
                                     "Fișier de test antivirus (inofensiv, dar detectat corect).")
                if signatures and (ext in EXECUTABLE_EXT or size <= 4096):
                    h = hashlib.sha256(head)
                    while chunk := f.read(1024 * 1024):
                        h.update(chunk)
                    hit = signatures.get(h.hexdigest())
                    if hit:
                        return Detection(path, hit, "threat", "MakCleaner", "Hash cunoscut de malware.")
        except OSError:
            pass

    # 2. Heuristics – suspicious.
    if RTLO in name:
        return Detection(path, "Heur.RTLO-Spoof", "suspicious", "MakCleaner",
                         "Numele folosește caracterul invers (RTLO) ca să ascundă extensia reală.")
    parts = lower.split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in EXECUTABLE_EXT and f".{parts[-2]}" in DOC_EXT:
        return Detection(path, "Heur.DoubleExtension", "suspicious", "MakCleaner",
                         f"Pare document (.{parts[-2]}) dar e executabil (.{parts[-1]}).")
    if lower == "autorun.inf" and len(Path(path).parts) <= 2:
        return Detection(path, "Heur.Autorun", "suspicious", "MakCleaner",
                         "autorun.inf în rădăcina unui disc – metodă clasică de răspândire prin stick USB.")
    parent = Path(path).parent
    try:
        parent = parent.resolve()
    except OSError:
        pass
    if ext in SCRIPT_EXT and any(parent == s for s in startup):
        return Detection(path, "Heur.StartupScript", "suspicious", "MakCleaner",
                         "Script care pornește automat odată cu Windows.")
    if ext in {".exe", ".scr", ".com", ".pif"} and _is_hidden(path) and any(
            str(parent).lower().startswith(str(t).lower()) for t in temps):
        return Detection(path, "Heur.HiddenTempExe", "suspicious", "MakCleaner",
                         "Executabil ascuns în folderul Temp.")
    return None


def quick_scan_paths() -> list[Path]:
    """Places malware usually lives: Downloads, Desktop, Temp, AppData, Startup, ProgramData."""
    home = Path.home()
    cands = [home / "Downloads", home / "Desktop", home / "Documents"] + _temp_dirs() + _startup_dirs()
    for var in ("APPDATA", "LOCALAPPDATA", "ProgramData", "PUBLIC"):
        p = env_path(var)
        if p:
            cands.append(p)
    out: list[Path] = []
    for c in cands:
        if not c.exists():
            continue
        c = c.resolve()
        # drop folders already covered by a parent in the list (e.g. Temp inside LocalAppData)
        if any(c == o or o in c.parents for o in out):
            continue
        out = [o for o in out if c not in o.parents] + [c]
    return out


def full_scan_paths() -> list[Path]:
    from .memory import drives
    return [Path(d[0]) for d in drives()]


def scan(paths: list[Path], progress: Callable[[str, int], None] | None = None,
         cancel: Callable[[], bool] | None = None, signatures: dict[str, str] | None = None) -> list[Detection]:
    if signatures is None:
        from .utils import app_data_dir
        signatures = load_signatures(app_data_dir() / "signatures.txt")
    sigs = signatures
    startup, temps = _startup_dirs(), _temp_dirs()
    found: list[Detection] = []
    n = 0
    skip_dirs = ("\\windows\\winsxs", "\\$recycle.bin", "\\system volume information")
    for root in paths:
        for entry in iter_files(root, cancel=cancel):
            if cancel and cancel():
                return found
            lp = entry.path.lower()
            if any(s in lp for s in skip_dirs):
                continue
            n += 1
            if progress and n % 200 == 0:
                progress(entry.path, n)
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            d = check_file(entry.path, size, sigs, startup, temps)
            if d:
                found.append(d)
    if progress:
        progress("", n)
    return found


# ---------------------------------------------------------------- Microsoft Defender

def mpcmdrun() -> str | None:
    """Newest MpCmdRun.exe (platform folder first, then Program Files)."""
    if not IS_WINDOWS:
        return None
    pd = env_path("ProgramData")
    cands = []
    if pd:
        cands = sorted(glob.glob(str(pd / "Microsoft" / "Windows Defender" / "Platform" / "*" / "MpCmdRun.exe")),
                       reverse=True)
    pf = env_path("ProgramFiles")
    if pf:
        cands.append(str(pf / "Windows Defender" / "MpCmdRun.exe"))
    return next((c for c in cands if os.path.isfile(c)), None)


def _ps_json(command: str, timeout: float = 60):
    r = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-Command", f"{command} | ConvertTo-Json -Depth 3 -Compress"], timeout=timeout)
    out = r.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def defender_status() -> dict:
    """Is Defender active, real-time on, and how old are its signatures?"""
    if not IS_WINDOWS:
        return {"available": False, "reason": "Disponibil doar pe Windows."}
    if not mpcmdrun():
        return {"available": False, "reason": "Microsoft Defender nu este instalat."}
    data = _ps_json("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                    "RealTimeProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureVersion,"
                    "QuickScanAge,FullScanAge,AMRunningMode")
    if not isinstance(data, dict):
        return {"available": True, "reason": "Nu am putut citi starea Defender."}
    data["available"] = True
    return data


def defender_update(timeout: float = 600) -> tuple[bool, str]:
    exe = mpcmdrun()
    if not exe:
        return False, "Microsoft Defender nu este disponibil."
    r = run_hidden([exe, "-SignatureUpdate"], timeout=timeout)
    return r.returncode == 0, (r.stdout or r.stderr).strip()[-800:]


def defender_scan(kind: str = "quick", path: str | None = None, timeout: float = 6 * 3600) -> tuple[int, str]:
    """kind: quick | full | custom. Returns (exit_code, output). Exit code 2 = threats found.

    Defender automatically applies its remediation (clean / quarantine / remove) to what it finds.
    """
    exe = mpcmdrun()
    if not exe:
        return -1, "Microsoft Defender nu este disponibil."
    args = [exe, "-Scan", "-ScanType", {"quick": "1", "full": "2", "custom": "3"}[kind]]
    if kind == "custom" and path:
        args += ["-File", path]
    r = run_hidden(args, timeout=timeout)
    return r.returncode, (r.stdout or r.stderr).strip()[-2000:]


def defender_threats() -> list[Detection]:
    """Threats Defender currently knows about on this PC."""
    if not IS_WINDOWS:
        return []
    data = _ps_json("Get-MpThreatDetection | Select-Object ThreatID,Resources,ActionSuccess,"
                    "@{n='Name';e={(Get-MpThreat -ThreatID $_.ThreatID).ThreatName}}")
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    # Defender keeps one record per detection event, so the same threat shows up many times.
    # Merge them by (name, files) and keep "active" if any record is still unresolved.
    merged: dict[tuple[str, str], dict] = {}
    for d in data:
        res = d.get("Resources") or []
        if isinstance(res, str):
            res = [res]
        files = []
        for r in res:
            f = r.split("_", 1)[-1].split("|", 1)[0].strip()
            if f and f not in files:
                files.append(f)
        path = ", ".join(files) or "?"
        name = d.get("Name") or f"ThreatID {d.get('ThreatID')}"
        m = merged.setdefault((name, path.lower()), {"name": name, "path": path, "active": False, "count": 0})
        m["count"] += 1
        m["active"] |= not d.get("ActionSuccess")
    out = []
    for m in merged.values():
        times = f" · detectat de {m['count']} ori" if m["count"] > 1 else ""
        if m["active"]:
            out.append(Detection(m["path"], m["name"], "threat", "Defender",
                                 f"Stare: ACTIV – încă prezent, folosește „Elimină cu Defender”{times}"))
        else:
            out.append(Detection(m["path"], m["name"], "resolved", "Defender",
                                 f"Stare: eliminat de Microsoft Defender – nu mai trebuie făcut nimic{times}"))
    return out


def defender_remove_all() -> tuple[bool, str]:
    """Ask Defender to remove every active threat it has detected (needs admin)."""
    if not IS_WINDOWS:
        return False, "Disponibil doar pe Windows."
    r = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", "Remove-MpThreat"], timeout=600)
    return r.returncode == 0, (r.stdout or r.stderr).strip()[-800:]
