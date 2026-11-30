"""Before / after reports: measure the PC before an action, measure again after, keep the history."""
from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .memory import memory_status
from .utils import IS_WINDOWS, app_data_dir, format_bytes


def system_drive() -> str:
    if IS_WINDOWS:
        return (os.environ.get("SystemDrive") or "C:") + "\\"
    return "/"


def disk_free(drive: str | None = None) -> int:
    try:
        return shutil.disk_usage(drive or system_drive()).free
    except OSError:
        return 0


@dataclass
class Metric:
    label: str
    before: float
    after: float
    unit: str = "bytes"          # "bytes" | "count" | "percent"
    lower_is_better: bool = True

    def fmt(self, v: float) -> str:
        if self.unit == "bytes":
            return format_bytes(v)
        if self.unit == "percent":
            return f"{v:.0f}%"
        return f"{int(v):,}"

    @property
    def before_text(self) -> str:
        return self.fmt(self.before)

    @property
    def after_text(self) -> str:
        return self.fmt(self.after)

    @property
    def delta(self) -> float:
        return self.after - self.before

    @property
    def improved(self) -> bool:
        return self.delta < 0 if self.lower_is_better else self.delta > 0

    @property
    def change_text(self) -> str:
        d = self.delta
        if abs(d) < (1 if self.unit != "bytes" else 1024):
            return "no change"
        sign = "+" if d > 0 else "−"
        body = self.fmt(abs(d))
        if self.unit != "percent" and self.before:
            pct = abs(d) / self.before * 100
            if pct >= 1:
                body += f" ({pct:.0f}%)"
        return f"{sign}{body}"


@dataclass
class Report:
    action: str
    metrics: list[Metric] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    date: float = field(default_factory=time.time)

    @property
    def date_text(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(self.date))

    @property
    def headline(self) -> str:
        wins = [m for m in self.metrics if m.improved]
        if not wins:
            return "Everything was already clean"
        m = wins[0]
        return f"{m.label}: {m.before_text} → {m.after_text}"

    def to_dict(self) -> dict:
        return {"action": self.action, "date": self.date, "notes": self.notes,
                "metrics": [asdict(m) for m in self.metrics]}

    @classmethod
    def from_dict(cls, d: dict) -> "Report":
        return cls(d["action"], [Metric(**m) for m in d.get("metrics", [])], d.get("notes", []), d.get("date", 0))


def ram_metric(before_used: int, after_used: int) -> Metric:
    return Metric("RAM in use", before_used, after_used)


def disk_metric(before_free: int, after_free: int) -> Metric:
    return Metric(f"Free space on {system_drive().rstrip(chr(92))}", before_free, after_free, lower_is_better=False)


def ram_used() -> int:
    return memory_status().used


class ReportStore:
    """Last 100 reports, newest first, in %LOCALAPPDATA%\\MakCleaner\\reports.json."""

    def __init__(self, path: Path | None = None, limit: int = 100) -> None:
        self.path = Path(path) if path else app_data_dir() / "reports.json"
        self.limit = limit

    def all(self) -> list[Report]:
        try:
            return [Report.from_dict(d) for d in json.loads(self.path.read_text("utf-8"))]
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def add(self, report: Report) -> None:
        items = [report] + self.all()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps([r.to_dict() for r in items[: self.limit]], indent=1), "utf-8")
        os.replace(tmp, self.path)

    def totals(self) -> dict:
        """Lifetime numbers for the dashboard."""
        freed = threats = 0
        for r in self.all():
            for m in r.metrics:
                if m.label == "Junk files" and m.improved:
                    freed += m.before - m.after
                elif m.label == "Active threats" and m.improved:
                    threats += m.before - m.after
        return {"freed": int(freed), "threats": int(threats), "runs": len(self.all())}
