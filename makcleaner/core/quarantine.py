"""Quarantine: detected files are moved out of reach and scrambled so they can't run,
but can still be restored if they turn out to be a false positive."""
from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .utils import app_data_dir

_KEY = 0x5A  # XOR scramble: the stored copy is not a valid executable / script any more.
_CHUNK = 1024 * 1024


@dataclass
class QuarantineItem:
    id: str
    original_path: str
    sha256: str
    size: int
    reason: str
    date: float

    @property
    def date_text(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(self.date))


def _xor_copy(src: Path, dst: Path) -> None:
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while chunk := fi.read(_CHUNK):
            fo.write(bytes(b ^ _KEY for b in chunk))


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


class Quarantine:
    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root) if root else app_data_dir() / "Quarantine"
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_file = self.root / "index.json"

    def _load(self) -> list[QuarantineItem]:
        try:
            return [QuarantineItem(**d) for d in json.loads(self.index_file.read_text("utf-8"))]
        except (OSError, ValueError, TypeError):
            return []

    def _save(self, items: list[QuarantineItem]) -> None:
        tmp = self.index_file.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(i) for i in items], indent=2), "utf-8")
        os.replace(tmp, self.index_file)

    def items(self) -> list[QuarantineItem]:
        return self._load()

    def add(self, path: Path, reason: str) -> QuarantineItem:
        """Scramble-copy the file into quarantine, then delete the original."""
        path = Path(path)
        item = QuarantineItem(uuid.uuid4().hex, str(path), sha256_of(path), path.stat().st_size, reason, time.time())
        dst = self.root / f"{item.id}.qbin"
        _xor_copy(path, dst)
        try:
            path.unlink()
        except PermissionError:
            os.chmod(path, 0o666)
            path.unlink()
        items = self._load()
        items.append(item)
        self._save(items)
        return item

    def restore(self, item_id: str, target: Path | None = None) -> Path:
        items = self._load()
        item = next(i for i in items if i.id == item_id)
        dst = Path(target or item.original_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            dst = dst.with_name(dst.stem + ".restored" + dst.suffix)
        _xor_copy(self.root / f"{item.id}.qbin", dst)  # XOR twice = original bytes
        (self.root / f"{item.id}.qbin").unlink(missing_ok=True)
        self._save([i for i in items if i.id != item_id])
        return dst

    def delete(self, item_id: str) -> None:
        (self.root / f"{item_id}.qbin").unlink(missing_ok=True)
        self._save([i for i in self._load() if i.id != item_id])
