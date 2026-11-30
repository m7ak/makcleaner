"""Junk file cleaner: temp files, caches, logs, crash dumps, update leftovers, recycle bin."""
from __future__ import annotations

import ctypes
import glob
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .utils import (IS_WINDOWS, clear_folder_contents, delete_path, dir_size, env_path,
                    format_bytes, is_admin)

ONE_HOUR = 3600


@dataclass
class JunkCategory:
    key: str
    name: str
    description: str
    group: str
    paths: list[Path] = field(default_factory=list)
    # Glob patterns of individual files (e.g. *.log) instead of whole folders.
    file_globs: list[str] = field(default_factory=list)
    needs_admin: bool = False
    default_on: bool = True
    min_age_seconds: float = 0  # skip very fresh files (an installer may still need them)
    special: str | None = None  # "recycle_bin" | "dns"
    size: int = 0
    count: int = 0

    @property
    def size_text(self) -> str:
        return format_bytes(self.size)


def _p(var: str, *parts: str) -> list[Path]:
    p = env_path(var, *parts)
    return [p] if p else []


def _browser_cache_dirs() -> dict[str, list[Path]]:
    local = env_path("LOCALAPPDATA")
    roaming = env_path("APPDATA")
    out: dict[str, list[Path]] = {}
    if local:
        chromium = {
            "Google Chrome": local / "Google" / "Chrome" / "User Data",
            "Microsoft Edge": local / "Microsoft" / "Edge" / "User Data",
            "Brave": local / "BraveSoftware" / "Brave-Browser" / "User Data",
            "Vivaldi": local / "Vivaldi" / "User Data",
        }
        for name, root in chromium.items():
            dirs: list[Path] = []
            # Every profile: Default, Profile 1, Profile 2, ...
            for profile in glob.glob(str(root / "*")):
                for sub in ("Cache", "Code Cache", "GPUCache", "Service Worker\\CacheStorage"):
                    dirs.append(Path(profile) / sub)
            for sub in ("ShaderCache", "GrShaderCache"):
                dirs.append(root / sub)
            out[name] = dirs
        out["Firefox"] = [Path(p) / "cache2" for p in glob.glob(str(local / "Mozilla" / "Firefox" / "Profiles" / "*"))]
    if roaming:
        out["Opera"] = [roaming / "Opera Software" / "Opera Stable" / "Cache",
                        roaming / "Opera Software" / "Opera GX Stable" / "Cache"]
    return out


def build_categories() -> list[JunkCategory]:
    """All cleanable categories for this machine. Paths that don't exist are dropped at scan time."""
    win = env_path("SystemRoot") or Path("C:/Windows")
    local = env_path("LOCALAPPDATA")
    cats: list[JunkCategory] = [
        JunkCategory("user_temp", "Fișiere temporare (utilizator)", "%TEMP% – resturi lăsate de programe și instalări.",
                     "Sistem", paths=_p("TEMP"), min_age_seconds=ONE_HOUR),
        JunkCategory("win_temp", "Fișiere temporare Windows", "C:\\Windows\\Temp",
                     "Sistem", paths=[win / "Temp"], needs_admin=True, min_age_seconds=ONE_HOUR),
        JunkCategory("thumbs", "Cache miniaturi (thumbnails)", "Se regenerează automat în Explorer.",
                     "Sistem", file_globs=[str(local / "Microsoft/Windows/Explorer/thumbcache_*.db")] if local else []),
        JunkCategory("crash_dumps", "Crash dumps", "Fișiere .dmp de la programe care s-au blocat.",
                     "Sistem", paths=(_p("LOCALAPPDATA", "CrashDumps") + [win / "Minidump"]),
                     file_globs=[str(win / "MEMORY.DMP")]),
        JunkCategory("wer", "Rapoarte de erori Windows", "Windows Error Reporting (WER).",
                     "Sistem", paths=_p("LOCALAPPDATA", "Microsoft", "Windows", "WER") +
                     _p("ProgramData", "Microsoft", "Windows", "WER", "ReportArchive") +
                     _p("ProgramData", "Microsoft", "Windows", "WER", "ReportQueue")),
        JunkCategory("win_logs", "Log-uri Windows", "Fișiere .log vechi din Windows\\Logs și CBS.",
                     "Sistem", paths=[win / "Logs" / "CBS"], file_globs=[str(win / "Logs/**/*.log")],
                     needs_admin=True, min_age_seconds=24 * ONE_HOUR),
        JunkCategory("update_cache", "Cache Windows Update", "Pachete de update deja instalate (SoftwareDistribution\\Download).",
                     "Sistem", paths=[win / "SoftwareDistribution" / "Download"], needs_admin=True),
        JunkCategory("delivery_opt", "Delivery Optimization", "Cache de update-uri partajate.",
                     "Sistem", paths=[win / "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache"],
                     needs_admin=True),
        JunkCategory("prefetch", "Prefetch", "Windows îl reface singur; primele porniri pot fi puțin mai lente.",
                     "Sistem", paths=[win / "Prefetch"], needs_admin=True, default_on=False),
        JunkCategory("dx_cache", "Cache shadere DirectX / GPU", "Cache de shadere; jocurile îl regenerează.",
                     "Sistem", paths=_p("LOCALAPPDATA", "D3DSCache") + _p("LOCALAPPDATA", "NVIDIA", "DXCache") +
                     _p("LOCALAPPDATA", "NVIDIA", "GLCache") + _p("LOCALAPPDATA", "AMD", "DxCache")),
        JunkCategory("inet_cache", "Cache Internet (Windows)", "INetCache folosit de aplicații Windows.",
                     "Sistem", paths=_p("LOCALAPPDATA", "Microsoft", "Windows", "INetCache")),
        JunkCategory("recycle_bin", "Coș de gunoi (Recycle Bin)", "Golește coșul de pe toate partițiile.",
                     "Sistem", special="recycle_bin"),
    ]
    for browser, dirs in _browser_cache_dirs().items():
        cats.append(JunkCategory(f"browser_{browser.lower().replace(' ', '_')}", f"Cache {browser}",
                                 "Doar cache-ul. Parolele, istoricul și cookie-urile NU sunt atinse.",
                                 "Browsere", paths=dirs))
    apps = [
        ("discord", "Cache Discord", _p("APPDATA", "discord", "Cache") + _p("APPDATA", "discord", "Code Cache")),
        ("spotify", "Cache Spotify", _p("LOCALAPPDATA", "Spotify", "Data")),
        ("teams", "Cache Microsoft Teams", _p("APPDATA", "Microsoft", "Teams", "Cache")),
        ("steam", "Steam – cache web & shadere", _p("LOCALAPPDATA", "Steam", "htmlcache")),
    ]
    for key, name, dirs in apps:
        cats.append(JunkCategory(f"app_{key}", name, "Cache de aplicație; se reface automat.", "Aplicații", paths=dirs))
    cats.append(JunkCategory("dns", "Cache DNS", "Golește cache-ul DNS (ipconfig /flushdns).", "Rețea",
                             special="dns"))
    return cats


def _recycle_bin_info() -> tuple[int, int]:
    if not IS_WINDOWS:
        return 0, 0

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]

    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(info)
    if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) == 0:  # type: ignore[attr-defined]
        return int(info.i64Size), int(info.i64NumItems)
    return 0, 0


def _glob_files(patterns: list[str]) -> list[Path]:
    out: list[Path] = []
    for pattern in patterns:
        out.extend(Path(p) for p in glob.glob(pattern, recursive=True) if os.path.isfile(p))
    return out


def scan(categories: list[JunkCategory], progress: Callable[[str, int, int], None] | None = None,
         cancel: Callable[[], bool] | None = None) -> list[JunkCategory]:
    """Measure every category. Returns only categories that exist on this machine."""
    found: list[JunkCategory] = []
    for i, cat in enumerate(categories):
        if cancel and cancel():
            break
        if progress:
            progress(cat.name, i, len(categories))
        cat.size = cat.count = 0
        if cat.special == "recycle_bin":
            cat.size, cat.count = _recycle_bin_info()
            if IS_WINDOWS:
                found.append(cat)
            continue
        if cat.special == "dns":
            if IS_WINDOWS:
                found.append(cat)
            continue
        cat.paths = [p for p in cat.paths if p.is_dir()]
        for p in cat.paths:
            s, c = dir_size(p)
            cat.size += s
            cat.count += c
        for f in _glob_files(cat.file_globs):
            try:
                cat.size += f.stat().st_size
                cat.count += 1
            except OSError:
                pass
        if cat.paths or cat.count:
            found.append(cat)
    if progress:
        progress("Gata", len(categories), len(categories))
    return found


def clean(categories: list[JunkCategory], progress: Callable[[str, int, int], None] | None = None,
          cancel: Callable[[], bool] | None = None) -> dict:
    """Delete the selected categories. Locked / in-use files are skipped, never forced."""
    from .utils import run_hidden
    admin = is_admin()
    result = {"freed": 0, "deleted": 0, "skipped": 0, "details": []}
    for i, cat in enumerate(categories):
        if cancel and cancel():
            break
        if progress:
            progress(cat.name, i, len(categories))
        freed = deleted = skipped = 0
        if cat.needs_admin and not admin:
            result["details"].append((cat.name, 0, "necesită administrator – sărit"))
            continue
        if cat.special == "recycle_bin":
            if IS_WINDOWS:
                # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
                ok = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7) in (0, -2147418113)  # type: ignore[attr-defined]
                freed, deleted = (cat.size, cat.count) if ok else (0, 0)
        elif cat.special == "dns":
            if IS_WINDOWS:
                run_hidden(["ipconfig", "/flushdns"], timeout=30)
        else:
            for p in cat.paths:
                f, d, s = clear_folder_contents(p, cat.min_age_seconds)
                freed, deleted, skipped = freed + f, deleted + d, skipped + s
            for f in _glob_files(cat.file_globs):
                got = delete_path(f)
                if f.exists():
                    skipped += 1
                else:
                    freed += got
                    deleted += 1
        result["freed"] += freed
        result["deleted"] += deleted
        result["skipped"] += skipped
        note = f"{deleted} șterse" + (f", {skipped} în uz (sărite)" if skipped else "")
        result["details"].append((cat.name, freed, note))
    if progress:
        progress("Gata", len(categories), len(categories))
    return result
