"""MakCleaner main window: sidebar navigation + pages, background task runner."""
from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from tkinter import messagebox

from . import __version__
from .core import system
from .core.quarantine import Quarantine
from .core.report import ReportStore
from .core.utils import IS_WINDOWS, is_admin
from .ui import theme as T
from .ui.pages import (AntivirusPage, DashboardPage, FilesPage, HistoryPage, JunkPage, QuarantinePage,
                       RamPage, SettingsPage, StartupPage)
from .ui.widgets import label

NAV = [
    ("dashboard", "⌂", "Dashboard", DashboardPage),
    ("junk", "🧹", "Junk Cleaner", JunkPage),
    ("ram", "⚡", "RAM Booster", RamPage),
    ("antivirus", "🛡", "Antivirus", AntivirusPage),
    ("files", "🗂", "Disk Analyzer", FilesPage),
    ("startup", "🚀", "Startup", StartupPage),
    ("quarantine", "🔒", "Quarantine", QuarantinePage),
    ("history", "📈", "Results History", HistoryPage),
    ("settings", "⚙", "Settings & Log", SettingsPage),
]


class App:
    def __init__(self) -> None:
        if IS_WINDOWS:
            try:  # crisp text on high-DPI screens
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
            except Exception:
                pass
        self.root = tk.Tk()
        self.root.title(f"MakCleaner {__version__}" + (" (Administrator)" if is_admin() else ""))
        self.root.geometry("1180x760")
        self.root.minsize(1020, 680)
        T.apply(self.root)
        self._set_icon()

        self.settings = system.Settings()
        self.log = system.ActivityLog()
        self.quarantine = Quarantine()
        self.reports = ReportStore()
        self._q: queue.Queue = queue.Queue()
        self.root.report_callback_exception = self._tk_error

        side = tk.Frame(self.root, bg=T.SIDEBAR, width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=T.SIDEBAR)
        brand.pack(fill="x", padx=20, pady=(24, 26))
        label(brand, "MakCleaner", (T.FONT, 17, "bold"), T.TEXT, T.SIDEBAR).pack(fill="x")
        label(brand, "PC cleaner + antivirus", T.F_SMALL, T.MUTED, T.SIDEBAR).pack(fill="x")

        self.container = tk.Frame(self.root, bg=T.BG)
        self.container.pack(side="left", fill="both", expand=True)
        self.pages: dict[str, tk.Frame] = {}
        self.nav_items: dict[str, tk.Frame] = {}
        for key, icon, name, cls in NAV:
            self.pages[key] = cls(self.container, self)
            self.nav_items[key] = self._nav_item(side, key, icon, name)
        label(side, f"v{__version__} · open source", T.F_SMALL, T.MUTED, T.SIDEBAR).pack(side="bottom", padx=20, pady=16)
        self.current: str | None = None
        self.show("dashboard")
        self.root.after(100, self._poll)

    # ---------------------------------------------------------------- navigation
    def _nav_item(self, parent, key, icon, name) -> tk.Frame:
        f = tk.Frame(parent, bg=T.SIDEBAR, cursor="hand2")
        f.pack(fill="x", padx=10, pady=1)
        bar = tk.Frame(f, bg=T.SIDEBAR, width=3)
        bar.pack(side="left", fill="y")
        ic = tk.Label(f, text=icon, bg=T.SIDEBAR, fg=T.MUTED, font=(T.FONT, 12), width=3)
        ic.pack(side="left", pady=9, padx=(6, 0))
        tx = tk.Label(f, text=name, bg=T.SIDEBAR, fg=T.MUTED, font=T.F_NAV, anchor="w")
        tx.pack(side="left", fill="x", expand=True)
        f._parts = (f, ic, tx)  # type: ignore[attr-defined]
        f._bar = bar  # type: ignore[attr-defined]
        for w in (f, ic, tx):
            w.bind("<Button-1>", lambda e, k=key: self.show(k))
            w.bind("<Enter>", lambda e, k=key: self._hover(k, True))
            w.bind("<Leave>", lambda e, k=key: self._hover(k, False))
        return f

    def _paint_nav(self, key: str, bg: str, fg: str, bar: str) -> None:
        item = self.nav_items[key]
        for w in item._parts:  # type: ignore[attr-defined]
            w.configure(bg=bg)
            if isinstance(w, tk.Label):
                w.configure(fg=fg)
        item._bar.configure(bg=bar)  # type: ignore[attr-defined]

    def _hover(self, key: str, on: bool) -> None:
        if key == self.current:
            return
        self._paint_nav(key, T.CARD if on else T.SIDEBAR, T.TEXT if on else T.MUTED, T.SIDEBAR if not on else T.CARD)

    def show(self, key: str) -> None:
        if self.current:
            self.pages[self.current].pack_forget()
            self._paint_nav(self.current, T.SIDEBAR, T.MUTED, T.SIDEBAR)
        self.current = key
        self._paint_nav(key, T.CARD, T.TEXT, T.ACCENT)
        page = self.pages[key]
        page.pack(fill="both", expand=True)
        page.on_show()

    # ---------------------------------------------------------------- background work
    def post(self, callback, *args) -> None:
        """Run callback(*args) on the UI thread (safe to call from worker threads)."""
        self._q.put((callback, args))

    def run_task(self, fn, on_done=None, on_error=None) -> threading.Event:
        """Run fn(post, is_cancelled) in a thread; deliver its result to on_done on the UI thread."""
        cancel = threading.Event()

        def target():
            try:
                res = fn(self.post, cancel.is_set)
            except Exception as e:  # noqa: BLE001 – shown to the user
                self.post(on_error or self._show_error, e)
            else:
                if on_done:
                    self.post(on_done, res)

        threading.Thread(target=target, daemon=True).start()
        return cancel

    def _poll(self) -> None:
        try:
            for _ in range(200):
                cb, args = self._q.get_nowait()
                try:
                    cb(*args)
                except Exception as e:  # noqa: BLE001
                    self._show_error(e)
        except queue.Empty:
            pass
        self.root.after(60, self._poll)

    def maybe_restore_point(self, post, progress) -> None:
        """Called from worker threads before a clean-up."""
        if self.settings["restore_point_before_clean"] and is_admin():
            post(progress.set, "Creating a Windows restore point…", 5)
            ok, msg = system.create_restore_point()
            self.log.write(f"Restore point: {msg}")

    def _show_error(self, e) -> None:
        self.log.write(f"ERROR: {e!r}")
        messagebox.showerror("MakCleaner", str(e), parent=self.root)

    def _tk_error(self, exc, val, tb) -> None:
        self._show_error(val)

    def _set_icon(self) -> None:
        from pathlib import Path
        ico = Path(__file__).resolve().parent / "data" / "icon.ico"
        if getattr(sys, "frozen", False):
            ico = Path(getattr(sys, "_MEIPASS", ".")) / "makcleaner" / "data" / "icon.ico"
        try:
            if ico.exists() and IS_WINDOWS:
                self.root.iconbitmap(default=str(ico))
        except tk.TclError:
            pass

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    App().run()
