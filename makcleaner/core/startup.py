"""Startup manager: programs that launch with Windows, and a reversible way to disable them."""
from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from .utils import IS_WINDOWS, app_data_dir, env_path

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]
BACKUP_KEY = r"Software\MakCleaner\DisabledStartup"


@dataclass
class StartupItem:
    name: str
    command: str
    location: str   # "HKCU\\...\\Run" or a folder path
    kind: str       # "registry" | "folder"
    enabled: bool = True
    hive: str = ""
    key: str = ""

    @property
    def uid(self) -> str:
        return f"{self.kind}|{self.hive}|{self.key}|{self.location}|{self.name}"


def _hive(name: str):
    import winreg
    return {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}[name]


def _startup_folders() -> list[Path]:
    out = []
    for var, sub in (("APPDATA", "Startup"), ("ProgramData", "StartUp")):
        p = env_path(var, "Microsoft", "Windows", "Start Menu", "Programs", sub)
        if p and p.is_dir():
            out.append(p)
    return out


def _disabled_folder() -> Path:
    d = app_data_dir() / "DisabledStartup"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _disabled_index() -> Path:
    return _disabled_folder() / "index.json"


def list_items() -> list[StartupItem]:
    items: list[StartupItem] = []
    if IS_WINDOWS:
        import winreg
        for hive, key in RUN_KEYS:
            try:
                with winreg.OpenKey(_hive(hive), key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append(StartupItem(name, str(value), f"{hive}\\{key}", "registry", True, hive, key))
                        i += 1
            except OSError:
                continue
        # Items we disabled earlier (kept in our backup key so they can be re-enabled).
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, BACKUP_KEY) as k:
                i = 0
                while True:
                    try:
                        vname, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    hive, key, name = vname.split("|", 2)
                    items.append(StartupItem(name, str(value), f"{hive}\\{key}", "registry", False, hive, key))
                    i += 1
        except OSError:
            pass
    for folder in _startup_folders():
        for f in folder.iterdir():
            if f.name.lower() == "desktop.ini":
                continue
            items.append(StartupItem(f.stem, str(f), str(folder), "folder", True))
    try:
        for d in json.loads(_disabled_index().read_text("utf-8")):
            items.append(StartupItem(d["name"], d["stored"], d["folder"], "folder", False))
    except (OSError, ValueError, KeyError):
        pass
    return items


def set_enabled(item: StartupItem, enabled: bool) -> None:
    """Disable = move the entry to a backup location. Enable = move it back. Nothing is lost."""
    if item.enabled == enabled:
        return
    if item.kind == "registry":
        import winreg
        backup_name = f"{item.hive}|{item.key}|{item.name}"
        if not enabled:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, BACKUP_KEY) as b:
                winreg.SetValueEx(b, backup_name, 0, winreg.REG_SZ, item.command)
            with winreg.OpenKey(_hive(item.hive), item.key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, item.name)
        else:
            with winreg.OpenKey(_hive(item.hive), item.key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, item.name, 0, winreg.REG_SZ, item.command)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, BACKUP_KEY, 0, winreg.KEY_SET_VALUE) as b:
                winreg.DeleteValue(b, backup_name)
    else:
        idx_file = _disabled_index()
        try:
            idx = json.loads(idx_file.read_text("utf-8"))
        except (OSError, ValueError):
            idx = []
        if not enabled:
            src = Path(item.command)
            stored = _disabled_folder() / f"{len(idx)}_{src.name}"
            shutil.move(str(src), stored)
            idx.append({"name": item.name, "stored": str(stored), "folder": item.location, "file": src.name})
        else:
            entry = next(d for d in idx if d["stored"] == item.command)
            shutil.move(entry["stored"], os.path.join(entry["folder"], entry["file"]))
            idx.remove(entry)
        idx_file.write_text(json.dumps(idx, indent=2), "utf-8")
    item.enabled = enabled
