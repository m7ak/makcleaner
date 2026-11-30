"""System helpers: restore points, settings and the activity log."""
from __future__ import annotations

import json
import time
from pathlib import Path

from .utils import IS_WINDOWS, app_data_dir, is_admin, run_hidden

DEFAULT_SETTINGS = {
    "restore_point_before_clean": True,
    "exclusions": [],          # folders never scanned or cleaned
    "large_file_min_mb": 500,
    "duplicate_min_mb": 1,
    "selected_junk": None,     # None = defaults
}


def create_restore_point(description: str = "MakCleaner - inainte de curatare") -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "Disponibil doar pe Windows."
    if not is_admin():
        return False, "Necesită drepturi de administrator."
    r = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                    f"Checkpoint-Computer -Description '{description}' -RestorePointType MODIFY_SETTINGS"],
                   timeout=300)
    if r.returncode == 0:
        return True, "Punct de restaurare creat."
    # Windows allows only one restore point per 24h by default – not an error for us.
    return False, (r.stderr or r.stdout).strip()[-300:] or "Punctul de restaurare nu a putut fi creat."


class Settings:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else app_data_dir() / "settings.json"
        self.data = dict(DEFAULT_SETTINGS)
        try:
            self.data.update(json.loads(self.path.read_text("utf-8")))
        except (OSError, ValueError):
            pass

    def __getitem__(self, k):
        return self.data.get(k, DEFAULT_SETTINGS.get(k))

    def __setitem__(self, k, v):
        self.data[k] = v
        self.save()

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), "utf-8")


class ActivityLog:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else app_data_dir() / "activity.log"

    def write(self, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {message}\n"
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass

    def tail(self, n: int = 200) -> list[str]:
        try:
            return self.path.read_text("utf-8").splitlines()[-n:]
        except OSError:
            return []

    def total_freed(self) -> int:
        """Sum of 'FREED <bytes>' markers – lifetime space recovered."""
        total = 0
        for line in self.tail(100000):
            if "FREED " in line:
                try:
                    total += int(line.split("FREED ", 1)[1].split()[0])
                except (ValueError, IndexError):
                    pass
        return total
