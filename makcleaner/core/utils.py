"""Shared helpers: platform detection, admin checks, sizes, safe deletion."""
from __future__ import annotations

import ctypes
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Callable, Iterable, Iterator

IS_WINDOWS = os.name == "nt"

# Never touch these, whatever a cleaner rule says.
_PROTECTED_NAMES = {
    "windows", "system32", "syswow64", "program files", "program files (x86)",
    "programdata", "users", "boot", "recovery", "$recycle.bin",
}


def format_bytes(num: float) -> str:
    """Human-readable size: 1536 -> '1.5 KB'."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024 or unit == "TB":
            return f"{num:.0f} {unit}" if unit == "B" else f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"


def env_path(var: str, *parts: str) -> Path | None:
    """Path built from an environment variable, or None when the variable is missing."""
    base = os.environ.get(var)
    if not base:
        return None
    return Path(base, *parts)


def is_admin() -> bool:
    if not IS_WINDOWS:
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Restart the program elevated (UAC prompt). Returns True when a new process was started."""
    if not IS_WINDOWS:
        return False
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe = sys.executable
        params = "-m makcleaner " + " ".join(f'"{a}"' for a in sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)  # type: ignore[attr-defined]
    return rc > 32


def is_protected(path: Path) -> bool:
    """True for drive roots and core system folders themselves (not their contents)."""
    p = Path(path)
    try:
        p = p.resolve()
    except OSError:
        pass
    if p.parent == p:  # drive / filesystem root
        return True
    return p.name.lower() in _PROTECTED_NAMES and len(p.parts) <= 3


def iter_files(root: Path, follow_symlinks: bool = False,
               cancel: Callable[[], bool] | None = None) -> Iterator[os.DirEntry]:
    """Fast recursive file walk with os.scandir; silently skips unreadable folders."""
    stack = [str(root)]
    while stack:
        if cancel and cancel():
            return
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=follow_symlinks):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=follow_symlinks):
                            yield entry
                    except OSError:
                        continue
        except (PermissionError, FileNotFoundError, NotADirectoryError, OSError):
            continue


def dir_size(root: Path) -> tuple[int, int]:
    """(total bytes, file count) for a folder."""
    total = count = 0
    for entry in iter_files(root):
        try:
            total += entry.stat(follow_symlinks=False).st_size
            count += 1
        except OSError:
            pass
    return total, count


def _on_rm_error(func, path, _exc):
    # Read-only files: clear the flag and retry once.
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def delete_path(path: Path) -> int:
    """Permanently delete a file or folder. Returns bytes freed (0 if locked / missing)."""
    p = Path(path)
    if is_protected(p):
        return 0
    try:
        if p.is_symlink() or p.is_file():
            size = p.lstat().st_size
            try:
                p.unlink()
            except PermissionError:
                os.chmod(p, stat.S_IWRITE)
                p.unlink()
            return size
        if p.is_dir():
            size, _ = dir_size(p)
            shutil.rmtree(p, onerror=_on_rm_error) if sys.version_info < (3, 12) else \
                shutil.rmtree(p, onexc=_on_rm_error)
            return size if not p.exists() else max(0, size - dir_size(p)[0])
    except OSError:
        return 0
    return 0


def clear_folder_contents(folder: Path, min_age_seconds: float = 0) -> tuple[int, int, int]:
    """Delete everything inside a folder but keep the folder itself.

    Returns (bytes_freed, items_deleted, items_skipped). Files in use are skipped.
    """
    import time
    freed = deleted = skipped = 0
    folder = Path(folder)
    if not folder.is_dir() or is_protected(folder):
        return 0, 0, 0
    now = time.time()
    try:
        children = list(os.scandir(folder))
    except OSError:
        return 0, 0, 0
    for entry in children:
        try:
            if min_age_seconds and now - entry.stat(follow_symlinks=False).st_mtime < min_age_seconds:
                skipped += 1
                continue
        except OSError:
            skipped += 1
            continue
        got = delete_path(Path(entry.path))
        if Path(entry.path).exists():
            skipped += 1
            freed += got
        else:
            deleted += 1
            freed += got
    return freed, deleted, skipped


def send_to_recycle_bin(paths: Iterable[Path]) -> bool:
    """Move files to the Recycle Bin (undoable). Falls back to False off Windows."""
    paths = [str(Path(p).resolve()) for p in paths]
    if not paths:
        return True
    if not IS_WINDOWS:
        return False
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
            ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_SILENT, FOF_NOERRORUI = 3, 0x40, 0x10, 0x4, 0x400
    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = "\0".join(paths) + "\0\0"
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    return ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op)) == 0  # type: ignore[attr-defined]


def run_hidden(args: list[str], timeout: float | None = None) -> subprocess.CompletedProcess:
    """Run a console command without flashing a window on Windows."""
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    return subprocess.run(args, capture_output=True, text=True, errors="replace",
                          timeout=timeout, **kwargs)


def app_data_dir() -> Path:
    """Where MakCleaner keeps its settings, logs and quarantine."""
    base = env_path("LOCALAPPDATA") or Path.home() / ".local" / "share"
    d = base / "MakCleaner"
    d.mkdir(parents=True, exist_ok=True)
    return d
