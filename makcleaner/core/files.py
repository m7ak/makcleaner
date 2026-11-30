"""Disk analysis: large files, duplicate files, empty folders, old downloads.

Nothing here deletes on its own – it finds candidates; the user picks; deletion goes to the
Recycle Bin so mistakes can be undone.
"""
from __future__ import annotations

import hashlib
import os
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .utils import iter_files

SKIP_PARTS = ("\\windows\\", "\\program files", "\\programdata\\", "\\$recycle.bin", "\\appdata\\",
              "\\system volume information", "/proc/", "/sys/", "\\.git\\", "/.git/")


@dataclass
class FileInfo:
    path: str
    size: int
    mtime: float

    @property
    def age_days(self) -> int:
        return int((time.time() - self.mtime) // 86400)


def _skip(path: str, root: Path | str = "") -> bool:
    """Skip system folders *below* the chosen root (choosing a folder inside AppData still works)."""
    r = os.path.normpath(str(root)).lower() if root else ""
    lp = os.path.normpath(path).lower()
    if r and lp.startswith(r):
        lp = lp[len(r):]
    lp = lp + ("\\" if "\\" in path else "/")
    return any(s in lp for s in SKIP_PARTS)


def find_large_files(roots: list[Path], min_size: int = 500 * 1024 * 1024, limit: int = 300,
                     progress: Callable[[str, int], None] | None = None,
                     cancel: Callable[[], bool] | None = None) -> list[FileInfo]:
    out: list[FileInfo] = []
    n = 0
    for root in roots:
        for e in iter_files(root, cancel=cancel):
            n += 1
            if progress and n % 500 == 0:
                progress(e.path, n)
            if _skip(e.path, root):
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_size >= min_size:
                out.append(FileInfo(e.path, st.st_size, st.st_mtime))
    out.sort(key=lambda f: -f.size)
    return out[:limit]


def _partial_hash(path: str, size: int) -> str | None:
    """Hash of first + last 64 KB – cheap pre-filter before the full hash."""
    try:
        with open(path, "rb") as f:
            h = hashlib.blake2b(f.read(65536), digest_size=16)
            if size > 131072:
                f.seek(-65536, os.SEEK_END)
                h.update(f.read(65536))
            return h.hexdigest()
    except OSError:
        return None


def _full_hash(path: str, cancel: Callable[[], bool] | None = None) -> str | None:
    h = hashlib.blake2b(digest_size=20)
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1024 * 1024):
                if cancel and cancel():
                    return None
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def find_duplicates(roots: list[Path], min_size: int = 1024 * 1024,
                    progress: Callable[[str, int], None] | None = None,
                    cancel: Callable[[], bool] | None = None) -> list[list[FileInfo]]:
    """Groups of identical files (same size -> same partial hash -> same full hash).

    In each group the first file is the one to KEEP (the oldest); the rest are duplicates.
    """
    by_size: dict[int, list[FileInfo]] = defaultdict(list)
    n = 0
    seen_inodes = set()
    for root in roots:
        for e in iter_files(root, cancel=cancel):
            n += 1
            if progress and n % 500 == 0:
                progress(e.path, n)
            if _skip(e.path, root):
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_size < min_size:
                continue
            ino = (st.st_dev, st.st_ino)
            if st.st_ino and ino in seen_inodes:  # hard links are not duplicates
                continue
            seen_inodes.add(ino)
            by_size[st.st_size].append(FileInfo(e.path, st.st_size, st.st_mtime))

    groups: list[list[FileInfo]] = []
    for size, files in by_size.items():
        if len(files) < 2:
            continue
        by_partial: dict[str, list[FileInfo]] = defaultdict(list)
        for f in files:
            ph = _partial_hash(f.path, size)
            if ph:
                by_partial[ph].append(f)
        for cands in by_partial.values():
            if len(cands) < 2:
                continue
            by_full: dict[str, list[FileInfo]] = defaultdict(list)
            for f in cands:
                if cancel and cancel():
                    return groups
                fh = _full_hash(f.path, cancel) if size > 131072 else _partial_hash(f.path, size)
                if fh:
                    by_full[fh].append(f)
            for same in by_full.values():
                if len(same) > 1:
                    groups.append(sorted(same, key=lambda f: f.mtime))
    groups.sort(key=lambda g: -g[0].size * (len(g) - 1))
    return groups


def find_empty_folders(roots: list[Path], cancel: Callable[[], bool] | None = None) -> list[str]:
    out: list[str] = []
    for root in roots:
        for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
            if cancel and cancel():
                return out
            if _skip(dirpath, root) or Path(dirpath) == Path(root):
                continue
            try:
                if not os.listdir(dirpath):
                    out.append(dirpath)
            except OSError:
                continue
    return out


def find_old_downloads(days: int = 90) -> list[FileInfo]:
    dl = Path.home() / "Downloads"
    if not dl.is_dir():
        return []
    cutoff = time.time() - days * 86400
    out = []
    for e in iter_files(dl):
        try:
            st = e.stat()
        except OSError:
            continue
        if st.st_mtime < cutoff:
            out.append(FileInfo(e.path, st.st_size, st.st_mtime))
    return sorted(out, key=lambda f: -f.size)
