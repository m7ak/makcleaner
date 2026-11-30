"""All application pages."""
from __future__ import annotations

import os
import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ..core import antivirus, files, junk, memory, startup
from ..core.report import Metric, Report, disk_free, disk_metric, ram_metric, ram_used
from ..core.utils import (IS_WINDOWS, format_bytes, is_admin, relaunch_as_admin,
                          send_to_recycle_bin)
from . import theme as T
from .widgets import BeforeAfter, Card, CheckTree, FlatButton, ProgressRow, Ring, label


def _active_threats(det) -> int:
    return sum(1 for d in det if d.severity == "threat")


class Page(tk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, parent, app):
        super().__init__(parent, bg=T.BG)
        self.app = app
        head = tk.Frame(self, bg=T.BG)
        head.pack(fill="x", padx=28, pady=(24, 4))
        label(head, self.title, T.F_TITLE, T.TEXT, T.BG).pack(fill="x")
        label(head, self.subtitle, T.F_BODY, T.MUTED, T.BG).pack(fill="x", pady=(2, 0))
        # Scrollable body: when everything fits, it fills the window (lists still stretch);
        # when it doesn't (small screens, a results card was added), a scrollbar appears.
        body = tk.Frame(self, bg=T.BG)
        body.pack(fill="both", expand=True, pady=(12, 0))
        self.canvas = tk.Canvas(body, bg=T.BG, highlightthickness=0, bd=0)
        self.vbar = ttk.Scrollbar(body, orient="vertical", command=self.canvas.yview, style="Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=self.vbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(self.canvas, bg=T.BG)
        self._win = self.canvas.create_window(28, 0, window=self.content, anchor="nw")
        self.content.bind("<Configure>", lambda e: self._layout())
        self.canvas.bind("<Configure>", lambda e: self._layout())
        self.canvas.bind("<Enter>", lambda e: self.canvas.bind_all("<MouseWheel>", self._wheel))
        self.canvas.bind("<Leave>", lambda e: self.canvas.unbind_all("<MouseWheel>"))
        self.busy = False
        self.results: BeforeAfter | None = None

    def _layout(self) -> None:
        cw, ch = self.canvas.winfo_width(), self.canvas.winfo_height()
        if cw <= 1:
            return
        need = self.content.winfo_reqheight() + 20
        self.canvas.itemconfigure(self._win, width=max(cw - 56, 100), height=max(ch - 20, need - 20))
        self.canvas.configure(scrollregion=(0, 0, cw, max(ch, need)))
        if need > ch:
            if not self.vbar.winfo_ismapped():
                self.vbar.pack(side="right", fill="y")
        elif self.vbar.winfo_ismapped():
            self.vbar.pack_forget()
            self.canvas.yview_moveto(0)

    def _wheel(self, event) -> None:
        try:
            cls = event.widget.winfo_class()
        except (AttributeError, tk.TclError):
            cls = ""
        if cls in ("Treeview", "Text"):
            return  # lists scroll themselves
        if self.content.winfo_reqheight() + 20 > self.canvas.winfo_height():
            self.canvas.yview_scroll(int(-event.delta / 120), "units")

    def scroll_to(self, widget) -> None:
        """Scroll so that widget is visible at the top."""
        self.update_idletasks()
        total = max(self.content.winfo_height(), 1)
        self.canvas.yview_moveto(max(0.0, (widget.winfo_y() - 10) / total))

    def on_show(self) -> None:
        pass

    def toolbar(self, parent=None) -> tk.Frame:
        bar = tk.Frame(parent or self.content, bg=T.BG)
        bar.pack(fill="x", pady=(0, 10))
        return bar

    def confirm(self, title: str, text: str) -> bool:
        return messagebox.askyesno(title, text, parent=self)

    def show_report(self, report: Report, before=None) -> None:
        """Save the report and show the before/after card on this page."""
        self.app.reports.add(report)
        if self.results is None:
            self.results = BeforeAfter(self.content)
        self.results.show(report)
        if before is not None:
            self.results.pack(fill="x", pady=(0, 10), before=before)
        else:
            self.results.pack(fill="x", pady=(0, 10))
        self.after(50, lambda: self.scroll_to(self.results))

    def hide_report(self) -> None:
        if self.results is not None:
            self.results.pack_forget()


# ============================================================ Dashboard

class DashboardPage(Page):
    title = "Dashboard"
    subtitle = "Your PC at a glance. Smart Scan finds junk, viruses and wasted RAM in one click."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.cpu = memory.CpuMeter()
        gauges = Card(self.content)
        gauges.pack(fill="x")
        self.gauges = gauges
        row = tk.Frame(gauges.body, bg=T.CARD)
        row.pack()
        self.ring_cpu = Ring(row, "CPU")
        self.ring_ram = Ring(row, "Memory")
        self.ring_disk = Ring(row, "System disk")
        for r in (self.ring_cpu, self.ring_ram, self.ring_disk):
            r.pack(side="left", padx=34, pady=4)

        cards = tk.Frame(self.content, bg=T.BG)
        cards.pack(fill="x", pady=14)
        for i in range(3):
            cards.columnconfigure(i, weight=1, uniform="c")
        c1 = Card(cards, "VIRUS PROTECTION")
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        self.av_status = label(c1.body, "Checking…", T.F_H2)
        self.av_status.pack(fill="x")
        self.av_detail = label(c1.body, "", T.F_SMALL, T.MUTED, wraplength=260)
        self.av_detail.pack(fill="x", pady=(4, 0))

        c2 = Card(cards, "PERMISSIONS")
        c2.grid(row=0, column=1, sticky="nsew", padx=7)
        admin = is_admin()
        label(c2.body, "Administrator ✓" if admin else "Standard user", T.F_H2,
              T.SUCCESS if admin else T.WARN).pack(fill="x")
        label(c2.body, "Full access to cleanup and RAM tools." if admin else
              "Some areas (Windows Temp, Update cache, standby RAM) need administrator rights.",
              T.F_SMALL, T.MUTED, wraplength=260).pack(fill="x", pady=(4, 8))
        if not admin and IS_WINDOWS:
            FlatButton(c2.body, "Restart as administrator", self._elevate, "ghost").pack(anchor="w")

        c3 = Card(cards, "TOTAL SPACE FREED")
        c3.grid(row=0, column=2, sticky="nsew", padx=(7, 0))
        self.freed_lbl = label(c3.body, "0 B", T.F_BIG, T.ACCENT)
        self.freed_lbl.pack(fill="x")
        self.freed_sub = label(c3.body, "since you started using MakCleaner", T.F_SMALL, T.MUTED)
        self.freed_sub.pack(fill="x")

        smart = Card(self.content)
        smart.pack(fill="x")
        top = tk.Frame(smart.body, bg=T.CARD)
        top.pack(fill="x")
        txt = tk.Frame(top, bg=T.CARD)
        txt.pack(side="left", fill="x", expand=True)
        label(txt, "Smart Scan", T.F_H2).pack(fill="x")
        label(txt, "Junk files + viruses + RAM, all at once. You see the results before anything is deleted.",
              T.F_SMALL, T.MUTED).pack(fill="x")
        self.fix_btn = FlatButton(top, "Fix everything", self._fix_all, "success", big=True)
        self.scan_btn = FlatButton(top, "Scan now", self._smart_scan, "primary", big=True)
        self.scan_btn.pack(side="right")
        self.progress = ProgressRow(smart.body, T.CARD)
        self.progress.pack(fill="x", pady=(12, 0))
        self.summary = tk.Frame(smart.body, bg=T.CARD)
        self.summary.pack(fill="x", pady=(8, 0))
        self._result = None
        self._tick()

    def on_show(self):
        self._refresh_totals()
        self.app.run_task(lambda post, c: antivirus.defender_status(), self._show_av)

    def _refresh_totals(self):
        self.freed_lbl.configure(text=format_bytes(self.app.log.total_freed()))
        t = self.app.reports.totals()
        extra = f" · {t['threats']} threats removed" if t["threats"] else ""
        self.freed_sub.configure(text=f"since you started using MakCleaner{extra}")

    def _elevate(self):
        if relaunch_as_admin():
            self.app.root.destroy()

    def _show_av(self, st: dict):
        if not st.get("available"):
            self.av_status.configure(text="MakCleaner scanner only", fg=T.WARN)
            self.av_detail.configure(text=st.get("reason", ""))
            return
        rt = st.get("RealTimeProtectionEnabled")
        age = st.get("AntivirusSignatureAge")
        mode = st.get("AMRunningMode") or ""
        if rt:
            self.av_status.configure(text="Protected ✓", fg=T.SUCCESS)
        elif "Passive" in str(mode):
            self.av_status.configure(text="Another antivirus is active", fg=T.ACCENT)
        else:
            self.av_status.configure(text="Real-time protection is OFF", fg=T.DANGER)
        details = []
        if age is not None:
            details.append(f"Definitions {age} day(s) old" if age else "Definitions up to date")
        if st.get("QuickScanAge") is not None:
            details.append(f"last scan {st['QuickScanAge']} day(s) ago")
        self.av_detail.configure(text=" · ".join(details) or "Microsoft Defender")

    def _tick(self):
        try:
            self.ring_cpu.set(self.cpu.percent())
            m = memory.memory_status()
            self.ring_ram.set(m.percent, f"{format_bytes(m.used)} / {format_bytes(m.total)}")
            d = memory.drives()
            if d:
                _root, total, free = d[0]
                self.ring_disk.set(100 * (total - free) / total, f"{format_bytes(free)} free")
        except Exception:
            pass
        self.after(1500, self._tick)

    # -- smart scan
    def _smart_scan(self):
        if self.busy:
            return
        self.busy = True
        self.scan_btn.set_enabled(False)
        self.fix_btn.pack_forget()
        self.hide_report()
        for w in self.summary.winfo_children():
            w.destroy()

        def work(post, cancel):
            cats = [c for c in junk.build_categories() if c.default_on]
            found = junk.scan(cats, lambda n, i, t: post(self.progress.set, f"Junk files: {n}", 45 * i / max(t, 1)), cancel)
            post(self.progress.set, "Looking for viruses in high-risk locations…", 50)
            det = antivirus.scan(antivirus.quick_scan_paths(),
                                 lambda p, n: post(self.progress.set, f"Viruses: {n:,} files checked – {p}",
                                                   50 + min(45, n / 2000)),
                                 cancel)
            det += antivirus.defender_threats()
            return found, det, memory.memory_status()

        self.progress.busy("Starting scan…")
        self.app.run_task(work, self._scan_done, self._failed)

    def _failed(self, e):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.fix_btn.set_enabled(True)
        self.progress.done(f"Error: {e}")

    def _scan_done(self, res):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.scan_btn.set_text("Scan again")
        found, det, mem = res
        self._result = res
        self.app.pages["antivirus"].load_detections(det)
        junk_size = sum(c.size for c in found)
        threats = _active_threats(det)
        susp = sum(d.severity == "suspicious" for d in det)
        self.progress.done("Scan complete.")
        grid = tk.Frame(self.summary, bg=T.CARD)
        grid.pack(fill="x")
        items = [
            ("Junk files", format_bytes(junk_size), T.WARN if junk_size > 100 * 1024 ** 2 else T.SUCCESS),
            ("Threats", str(threats), T.DANGER if threats else T.SUCCESS),
            ("Suspicious (review)", str(susp), T.WARN if susp else T.SUCCESS),
            ("RAM in use", f"{mem.percent:.0f}%", T.WARN if mem.percent > 70 else T.SUCCESS),
        ]
        for i, (name, val, col) in enumerate(items):
            grid.columnconfigure(i, weight=1)
            f = tk.Frame(grid, bg=T.CARD)
            f.grid(row=0, column=i, sticky="w")
            label(f, val, (T.FONT, 18, "bold"), col).pack(anchor="w")
            label(f, name, T.F_SMALL, T.MUTED).pack(anchor="w")
        if susp:
            label(self.summary, "Suspicious files are never deleted automatically – review them on the Antivirus page.",
                  T.F_SMALL, T.MUTED).pack(fill="x", pady=(8, 0))
        self.fix_btn.pack(side="right", padx=(0, 10))
        self.app.pages["junk"].load_scan(found)

    def _fix_all(self):
        if not self._result or self.busy:
            return
        found, det, _ = self._result
        threats = [d for d in det if d.severity == "threat" and d.engine == "MakCleaner"]
        defender_active = any(d.engine == "Defender" and d.severity == "threat" for d in det)
        self.busy = True
        self.fix_btn.set_enabled(False)
        self.scan_btn.set_enabled(False)
        self.progress.busy("Fixing…")

        def work(post, cancel):
            before = {"junk": sum(c.size for c in found), "disk": disk_free(), "ram": ram_used(),
                      "threats": _active_threats(det)}
            self.app.maybe_restore_point(post, self.progress)
            post(self.progress.set, "Cleaning junk files…", 30)
            r = junk.clean(found, lambda n, i, t: post(self.progress.set, f"Cleaning: {n}", 30 + 35 * i / max(t, 1)), cancel)
            post(self.progress.set, "Quarantining threats…", 70)
            q = 0
            for d in threats:
                try:
                    self.app.quarantine.add(Path(d.path), d.name)
                    q += 1
                except OSError:
                    pass
            if defender_active:
                antivirus.defender_remove_all()
            post(self.progress.set, "Optimizing RAM…", 85)
            m = memory.optimize_ram()
            post(self.progress.set, "Measuring the result…", 95)
            remaining_junk = sum(c.size for c in junk.scan(found))
            remaining_threats = (len(threats) - q) + (_active_threats(antivirus.defender_threats()) if defender_active else 0)
            report = Report("Fix everything", [
                Metric("Junk files", before["junk"], remaining_junk),
                disk_metric(before["disk"], disk_free()),
                ram_metric(before["ram"], m["after"].used),
                Metric("Active threats", before["threats"], remaining_threats, unit="count"),
            ], [f"{r['deleted']:,} junk items deleted"
                + (f", {r['skipped']:,} were in use and skipped" if r["skipped"] else ""),
                f"{q} threat(s) moved to quarantine" if q else "No threats needed quarantine"])
            return r, q, m, report

        def done(res):
            r, q, m, report = res
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.fix_btn.set_enabled(True)
            self.fix_btn.pack_forget()
            for w in self.summary.winfo_children():
                w.destroy()
            self.app.log.write(f"Fix everything: FREED {r['freed']} bytes, {q} quarantined, RAM +{m['freed']}")
            self.progress.done(f"Done! Freed {format_bytes(r['freed'])} of disk space and {format_bytes(m['freed'])} of RAM.")
            self.show_report(report, before=self.gauges)
            self._refresh_totals()
            self._result = None

        self.app.run_task(work, done, self._failed)


# ============================================================ Junk cleaner

class JunkPage(Page):
    title = "Junk Cleaner"
    subtitle = "Temp files, caches, logs, crash dumps, old updates, Recycle Bin. Files in use are skipped automatically."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        self.scan_btn = FlatButton(bar, "Scan", self.scan)
        self.scan_btn.pack(side="left")
        self.clean_btn = FlatButton(bar, "Clean selected", self.clean, "success")
        self.clean_btn.pack(side="left", padx=8)
        self.total = label(bar, "", T.F_H2, T.ACCENT, T.BG)
        self.total.pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("name", "Category", 260), ("size", "Size", 100),
                                             ("count", "Files", 80), ("desc", "Details", 380)], height=14)
        self.tree.pack(fill="both", expand=True)
        self.tree.on_change = self._update_total
        self._scanned = False

    def on_show(self):
        if not self._scanned and not self.busy:
            self.scan()

    def load_scan(self, found: list[junk.JunkCategory]):
        self.tree.clear()
        admin = is_admin()
        groups: dict[str, list[junk.JunkCategory]] = {}
        for c in found:
            groups.setdefault(c.group, []).append(c)
        for g, cats in groups.items():
            self.tree.add_group(g.upper())
            for c in cats:
                locked = c.needs_admin and not admin
                desc = ("🔒 needs administrator · " if locked else "") + c.description
                self.tree.add([c.name, c.size_text if c.special != "dns" else "—",
                               c.count if c.special != "dns" else "—", desc],
                              payload=c, checked=c.default_on and not locked,
                              tags=("off",) if locked else ())
        self._scanned = True
        self._update_total()

    def _update_total(self):
        sel = self.tree.checked()
        self.total.configure(text=f"Selected: {format_bytes(sum(c.size for c in sel))}" if sel else "")

    def scan(self, keep_report: bool = False):
        if self.busy:
            return
        self.busy = True
        self.scan_btn.set_enabled(False)
        if not keep_report:
            self.hide_report()
        self.progress.busy("Scanning…")

        def work(post, cancel):
            return junk.scan(junk.build_categories(),
                             lambda n, i, t: post(self.progress.set, f"Scanning: {n}", 100 * i / max(t, 1)), cancel)

        def done(found):
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.load_scan(found)
            if not keep_report:
                self.progress.done(f"Found {format_bytes(sum(c.size for c in found))} in {len(found)} categories.")

        self.app.run_task(work, done, self._fail)

    def _fail(self, e):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.clean_btn.set_enabled(True)
        self.progress.done(f"Error: {e}")

    def clean(self):
        sel = self.tree.checked()
        if not sel or self.busy:
            return
        if not self.confirm("Clean up", f"Delete {format_bytes(sum(c.size for c in sel))} from {len(sel)} categories?"):
            return
        self.busy = True
        self.clean_btn.set_enabled(False)
        self.progress.busy("Cleaning…")

        def work(post, cancel):
            before_junk, before_disk = sum(c.size for c in sel), disk_free()
            self.app.maybe_restore_point(post, self.progress)
            r = junk.clean(sel, lambda n, i, t: post(self.progress.set, f"Cleaning: {n}", 100 * i / max(t, 1)), cancel)
            post(self.progress.busy, "Measuring the result…")
            after_junk = sum(c.size for c in junk.scan(sel))
            notes = [f"{r['deleted']:,} items deleted from {len(sel)} categories"]
            if r["skipped"]:
                notes.append(f"{r['skipped']:,} files were in use by running programs and were left alone")
            report = Report("Junk cleanup", [Metric("Junk files", before_junk, after_junk),
                                             disk_metric(before_disk, disk_free())], notes)
            return r, report

        def done(res):
            r, report = res
            self.busy = False
            self.clean_btn.set_enabled(True)
            self.app.log.write(f"Cleanup: FREED {r['freed']} bytes, {r['deleted']} items, {r['skipped']} in use")
            self.progress.done(f"Freed {format_bytes(r['freed'])} · {r['deleted']:,} items deleted"
                               + (f" · {r['skipped']:,} in use (skipped)" if r["skipped"] else ""))
            self.show_report(report, before=self.tree)
            self._scanned = False
            self.scan(keep_report=True)

        self.app.run_task(work, done, self._fail)


# ============================================================ RAM

class RamPage(Page):
    title = "RAM Booster"
    subtitle = "Frees memory that programs hold on to for no reason. Nothing is closed and no data is lost."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        top = Card(self.content)
        top.pack(fill="x")
        row = tk.Frame(top.body, bg=T.CARD)
        row.pack(fill="x")
        self.ring = Ring(row, "RAM in use", size=170, width=14)
        self.ring.pack(side="left", padx=(10, 30))
        info = tk.Frame(row, bg=T.CARD)
        info.pack(side="left", fill="both", expand=True)
        self.info = label(info, "", T.F_H2)
        self.info.pack(fill="x", pady=(18, 4))
        self.result = label(info, "", T.F_BODY, T.SUCCESS)
        self.result.pack(fill="x", pady=(0, 12))
        self.standby = tk.BooleanVar(value=True)
        ttk.Checkbutton(info, text="Also clear the standby memory cache (needs administrator)",
                        variable=self.standby).pack(anchor="w", pady=(0, 12))
        self.btn = FlatButton(info, "Boost RAM now", self.optimize, big=True)
        self.btn.pack(anchor="w")
        self.list_title = label(self.content, "PROGRAMS USING THE MOST MEMORY", (T.FONT, 9, "bold"), T.MUTED, T.BG)
        self.list_title.pack(fill="x", pady=(18, 6))
        self.tree = CheckTree(self.content, [("name", "Process", 300), ("pid", "PID", 80), ("mem", "Memory", 120)],
                              height=8, checkable=False)
        self.tree.pack(fill="both", expand=True)
        bar = self.toolbar()
        FlatButton(bar, "End selected process", self.kill, "ghost").pack(side="left", pady=(10, 0))
        self._refresh_job = None

    def on_show(self):
        self.refresh()

    def refresh(self):
        m = memory.memory_status()
        self.ring.set(m.percent)
        self.info.configure(text=f"{format_bytes(m.used)} used of {format_bytes(m.total)} · "
                                 f"{format_bytes(m.available)} free")
        self.app.run_task(lambda post, c: memory.list_processes()[:25], self._fill)
        if self._refresh_job:
            self.after_cancel(self._refresh_job)
        self._refresh_job = self.after(4000, lambda: self.winfo_ismapped() and self.refresh())

    def _fill(self, procs):
        sel = {self.tree.tree.set(i, "pid") for i in self.tree.tree.selection()}
        self.tree.clear()
        for pid, name, ws in procs:
            iid = self.tree.add([name, pid, format_bytes(ws)], payload=(pid, name), sort={"mem": ws, "pid": pid})
            if str(pid) in sel:
                self.tree.tree.selection_add(iid)

    def optimize(self):
        if self.busy:
            return
        self.busy = True
        self.btn.set_enabled(False)
        self.result.configure(text="Boosting…", fg=T.MUTED)

        def done(r):
            self.busy = False
            self.btn.set_enabled(True)
            self.app.log.write(f"RAM: +{r['freed']} bytes, {r['processes']} processes")
            extra = " · standby cache cleared" if r["standby_purged"] else ""
            self.result.configure(text=f"✓ Freed {format_bytes(r['freed'])} from {r['processes']} processes{extra}",
                                  fg=T.SUCCESS)
            b, a = r["before"], r["after"]
            notes = [f"Memory trimmed in {r['processes']} running programs – none of them were closed"]
            if r["standby_purged"]:
                notes.append("Standby cache cleared")
            self.show_report(Report("RAM boost", [
                ram_metric(b.used, a.used),
                Metric("RAM in use (%)", b.percent, a.percent, unit="percent"),
                Metric("Free RAM", b.available, a.available, lower_is_better=False),
            ], notes), before=self.list_title)
            self.refresh()

        def fail(e):
            self.busy = False
            self.btn.set_enabled(True)
            self.result.configure(text=f"Error: {e}", fg=T.DANGER)

        self.app.run_task(lambda post, c: memory.optimize_ram(self.standby.get()), done, fail)

    def kill(self):
        sel = self.tree.selected_payloads()
        if not sel:
            return
        pid, name = sel[0]
        if not self.confirm("End process", f"End “{name}” (PID {pid})? Any unsaved work in it will be lost."):
            return
        try:
            if IS_WINDOWS:
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, creationflags=0x08000000)
            else:
                os.kill(pid, 15)
        except Exception as e:
            messagebox.showerror("Error", str(e), parent=self)
        self.refresh()


# ============================================================ Antivirus

class AntivirusPage(Page):
    title = "Antivirus"
    subtitle = "Microsoft Defender (full engine, updated daily) + the MakCleaner scanner (signatures and heuristics)."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        status = Card(self.content)
        status.pack(fill="x")
        srow = tk.Frame(status.body, bg=T.CARD)
        srow.pack(fill="x")
        self.status = label(srow, "Checking Microsoft Defender…", T.F_H2)
        self.status.pack(side="left")
        FlatButton(srow, "Update definitions", self.update_sigs, "ghost").pack(side="right")

        bar = self.toolbar()
        bar.pack_configure(pady=(14, 10))
        self.btns = [
            FlatButton(bar, "Quick scan", lambda: self.scan("quick")),
            FlatButton(bar, "Full scan", lambda: self.scan("full"), "ghost"),
            FlatButton(bar, "Scan a folder…", lambda: self.scan("custom"), "ghost"),
        ]
        for b in self.btns:
            b.pack(side="left", padx=(0, 8))
        self.stop_btn = FlatButton(bar, "Stop", self.stop, "danger")
        self.defender_var = tk.BooleanVar(value=IS_WINDOWS)
        if IS_WINDOWS:
            tk.Checkbutton(bar, text="include Microsoft Defender", variable=self.defender_var, bg=T.BG, fg=T.MUTED,
                           selectcolor=T.CARD, activebackground=T.BG, activeforeground=T.TEXT,
                           font=T.F_SMALL, bd=0).pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("sev", "Type", 110), ("name", "Threat", 190),
                                             ("path", "File", 420), ("engine", "Engine", 100)], height=10)
        self.tree.pack(fill="both", expand=True)
        self.detail = label(self.content, "", T.F_SMALL, T.MUTED, T.BG)
        self.detail.pack(fill="x", pady=(6, 0))
        self.tree.tree.bind("<<TreeviewSelect>>", self._show_detail)
        actions = self.toolbar()
        actions.pack_configure(pady=(10, 0))
        FlatButton(actions, "Quarantine selected", self.quarantine_sel, "success").pack(side="left")
        FlatButton(actions, "Delete permanently", self.delete_sel, "danger").pack(side="left", padx=8)
        FlatButton(actions, "Ignore", self.ignore_sel, "ghost").pack(side="left")
        if IS_WINDOWS:
            FlatButton(actions, "Remove with Defender", self.defender_remove, "ghost").pack(side="right")
        self._cancel = None

    def on_show(self):
        self.app.run_task(lambda post, c: antivirus.defender_status(), self._status)

    def _status(self, st):
        if not st.get("available"):
            self.status.configure(text=f"⚠ {st.get('reason', 'Defender unavailable')} – using the MakCleaner scanner only.",
                                  fg=T.WARN)
            self.defender_var.set(False)
            return
        rt = st.get("RealTimeProtectionEnabled")
        age = st.get("AntivirusSignatureAge")
        txt = "✓ Microsoft Defender is active" if rt else "⚠ Defender real-time protection is off"
        if age is not None:
            txt += f" · definitions {age} day(s) old" if age else " · definitions up to date"
        self.status.configure(text=txt, fg=T.SUCCESS if rt else T.WARN)

    def load_detections(self, det: list[antivirus.Detection]):
        self.tree.clear()
        order = {"threat": 0, "suspicious": 1, "resolved": 2}
        labels = {"threat": "THREAT", "suspicious": "Suspicious", "resolved": "Removed ✓"}
        for d in sorted(det, key=lambda d: order.get(d.severity, 3)):
            can_act = d.engine == "MakCleaner"
            self.tree.add([labels.get(d.severity, d.severity), d.name, d.path, d.engine], payload=d,
                          checked=d.severity == "threat" and can_act, tags=(d.severity,))

    def _show_detail(self, _e=None):
        sel = self.tree.selected_payloads()
        self.detail.configure(text=sel[0].detail if sel else "")

    def _set_busy(self, busy: bool):
        self.busy = busy
        for b in self.btns:
            b.set_enabled(not busy)
        if busy:
            self.stop_btn.pack(side="left")
        else:
            self.stop_btn.pack_forget()

    def stop(self):
        if self._cancel:
            self._cancel.set()
            self.progress.set("Stopping…")

    def scan(self, kind: str):
        if self.busy:
            return
        target = None
        if kind == "custom":
            target = filedialog.askdirectory(parent=self, title="Choose a folder to scan")
            if not target:
                return
        paths = {"quick": antivirus.quick_scan_paths, "full": antivirus.full_scan_paths}.get(kind, lambda: [Path(target)])()
        use_def = self.defender_var.get()
        self._set_busy(True)
        self.hide_report()
        self.tree.clear()
        self.progress.busy("Scanning…")

        def work(post, cancel):
            det = antivirus.scan(paths, lambda p, n: post(self.progress.set, f"{n:,} files checked · {p}"), cancel)
            if use_def and not cancel():
                post(self.progress.busy, "Microsoft Defender is scanning"
                     + (" (full scan – this can take a while)…" if kind == "full" else "…"))
                antivirus.defender_scan(kind, target)
                det += antivirus.defender_threats()
            return det

        def done(det):
            self._set_busy(False)
            self.load_detections(det)
            threats = _active_threats(det)
            susp = sum(d.severity == "suspicious" for d in det)
            resolved = sum(d.severity == "resolved" for d in det)
            self.app.log.write(f"Antivirus {kind} scan: {threats} threats, {susp} suspicious, {resolved} already removed")
            if not threats and not susp:
                extra = f" ({resolved} old threat(s) already removed by Defender)" if resolved else ""
                self.progress.done(f"✓ No active threats. Your PC is clean.{extra}")
            else:
                self.progress.done(f"Found {threats} active threat(s) and {susp} suspicious file(s)"
                                   + (f"; {resolved} already removed by Defender." if resolved else "."))

        def fail(e):
            self._set_busy(False)
            self.progress.done(f"Error: {e}")

        self._cancel = self.app.run_task(work, done, fail)

    def update_sigs(self):
        self.progress.busy("Updating Defender definitions…")
        self.app.run_task(lambda post, c: antivirus.defender_update(),
                          lambda r: (self.progress.done("✓ Definitions updated." if r[0] else f"Could not update: {r[1]}"),
                                     self.on_show()),
                          lambda e: self.progress.done(f"Error: {e}"))

    def _all(self) -> list[antivirus.Detection]:
        return list(self.tree.payload.values())

    def _targets(self):
        items = [d for d in (self.tree.checked() or self.tree.selected_payloads()) if d.severity != "resolved"]
        mine = [d for d in items if d.engine == "MakCleaner"]
        if len(mine) < len(items):
            messagebox.showinfo("Defender", "Threats found by Microsoft Defender are handled by Defender itself. "
                                "Use “Remove with Defender” for any that are still active.", parent=self)
        return mine

    def _threat_report(self, action: str, before: int, handled: list, note: str) -> None:
        after = _active_threats(self._all())
        notes = [note] + [f"{d.name}: {d.path}" for d in handled[:5]]
        if len(handled) > 5:
            notes.append(f"…and {len(handled) - 5} more")
        self.show_report(Report(action, [
            Metric("Active threats", before, after, unit="count"),
        ], notes), before=self.tree)

    def quarantine_sel(self):
        items = self._targets()
        before = _active_threats(self._all())
        done = []
        for d in items:
            try:
                self.app.quarantine.add(Path(d.path), d.name)
                done.append(d)
            except OSError as e:
                messagebox.showerror("Error", f"{d.path}\n{e}", parent=self)
        if done:
            self.tree.remove_payloads(done)
            self.app.log.write(f"Quarantine: {len(done)} files")
            self.progress.done(f"✓ {len(done)} file(s) moved to quarantine (restore them from the Quarantine page).")
            self._threat_report("Threats quarantined", before, done,
                                f"{len(done)} file(s) encrypted in quarantine – they can no longer run")

    def delete_sel(self):
        items = self._targets()
        if not items or not self.confirm("Delete permanently", f"Permanently delete {len(items)} file(s)? This cannot be undone."):
            return
        before = _active_threats(self._all())
        done = []
        for d in items:
            try:
                os.remove(d.path)
                done.append(d)
            except OSError as e:
                messagebox.showerror("Error", f"{d.path}\n{e}", parent=self)
        self.tree.remove_payloads(done)
        self.app.log.write(f"Antivirus: {len(done)} files permanently deleted")
        if done:
            self._threat_report("Threats deleted", before, done, f"{len(done)} file(s) permanently deleted")

    def defender_remove(self):
        before_list = self._all()
        before = _active_threats(before_list)
        self.progress.busy("Microsoft Defender is removing active threats…")

        def work(post, cancel):
            ok, msg = antivirus.defender_remove_all()
            return ok, msg, antivirus.defender_threats()

        def done(res):
            ok, msg, fresh = res
            self.load_detections([d for d in before_list if d.engine != "Defender"] + fresh)
            self.progress.done("✓ Defender removed the active threats." if ok else f"Defender: {msg or 'error'}")
            removed = [d for d in before_list if d.engine == "Defender" and d.severity == "threat"]
            self._threat_report("Threats removed by Defender", before, removed, "Microsoft Defender remediation applied")

        self.app.run_task(work, done, lambda e: self.progress.done(f"Error: {e}"))

    def ignore_sel(self):
        self.tree.remove_payloads(self.tree.checked() or self.tree.selected_payloads())


# ============================================================ Files (disk analyzer)

class FilesPage(Page):
    title = "Disk Analyzer"
    subtitle = "Scans every file: the biggest ones, duplicates, empty folders and old downloads. Deleting goes to the Recycle Bin."

    MODES = [("large", "Large files"), ("dupes", "Duplicates"), ("empty", "Empty folders"), ("old", "Old downloads")]

    def __init__(self, parent, app):
        super().__init__(parent, app)
        tabs = self.toolbar()
        self.mode = "large"
        self.tab_btns = {}
        for key, name in self.MODES:
            b = FlatButton(tabs, name, lambda k=key: self.set_mode(k), "primary" if key == "large" else "ghost")
            b.pack(side="left", padx=(0, 6))
            self.tab_btns[key] = b
        bar = self.toolbar()
        label(bar, "Where:", T.F_BODY, T.MUTED, T.BG).pack(side="left")
        roots = [str(Path.home())] + [d[0] for d in memory.drives()]
        self.root_var = tk.StringVar(value=roots[0])
        ttk.Combobox(bar, textvariable=self.root_var, values=roots, width=34).pack(side="left", padx=6)
        FlatButton(bar, "…", self._browse, "ghost").pack(side="left")
        label(bar, "  Min size (MB):", T.F_BODY, T.MUTED, T.BG).pack(side="left")
        self.min_var = tk.StringVar(value=str(app.settings["large_file_min_mb"]))
        tk.Entry(bar, textvariable=self.min_var, width=6, bg=T.SIDEBAR, fg=T.TEXT, insertbackground=T.TEXT,
                 relief="flat", font=T.F_BODY).pack(side="left", padx=6, ipady=4)
        self.scan_btn = FlatButton(bar, "Scan", self.scan)
        self.scan_btn.pack(side="left", padx=8)
        self.stop_btn = FlatButton(bar, "Stop", lambda: self._cancel and self._cancel.set(), "danger")
        self.total = label(bar, "", T.F_H2, T.ACCENT, T.BG)
        self.total.pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("path", "File", 560), ("size", "Size", 100), ("age", "Age", 90)],
                              height=13)
        self.tree.pack(fill="both", expand=True)
        self.tree.on_change = self._update_total
        self.tree.tree.bind("<Double-1>", self._open_location)
        actions = self.toolbar()
        actions.pack_configure(pady=(10, 0))
        FlatButton(actions, "Move selected to Recycle Bin", self.delete, "danger").pack(side="left")
        FlatButton(actions, "Open location", self._open_location, "ghost").pack(side="left", padx=8)
        label(actions, "Double-click = show in Explorer", T.F_SMALL, T.MUTED, T.BG).pack(side="right")
        self._cancel = None

    def set_mode(self, key):
        self.mode = key
        for k, b in self.tab_btns.items():
            kind = "primary" if k == key else "ghost"
            b._bg, b._hover, fg = FlatButton.KINDS[kind]
            b.configure(bg=b._bg, fg=fg)
        self.min_var.set(str(self.app.settings["large_file_min_mb"] if key == "large" else
                             self.app.settings["duplicate_min_mb"] if key == "dupes" else 0))
        self.tree.clear()
        self.hide_report()
        self.progress.set("")

    def _browse(self):
        d = filedialog.askdirectory(parent=self)
        if d:
            self.root_var.set(d)

    def _update_total(self):
        sel = self.tree.checked()
        size = sum(f.size for f in sel if isinstance(f, files.FileInfo))
        self.total.configure(text=f"{len(sel)} selected · {format_bytes(size)}" if sel else "")

    def scan(self):
        if self.busy:
            return
        root = Path(self.root_var.get())
        if not root.exists():
            messagebox.showerror("Error", "That folder does not exist.", parent=self)
            return
        try:
            min_mb = float(self.min_var.get() or 0)
        except ValueError:
            min_mb = 0
        mode = self.mode
        self.busy = True
        self.scan_btn.set_enabled(False)
        self.stop_btn.pack(side="left")
        self.tree.clear()
        self.hide_report()
        self.progress.busy("Scanning all files…")

        def prog(p, n):
            self.app.post(self.progress.set, f"{n:,} files · {p}")

        def work(post, cancel):
            if mode == "large":
                return files.find_large_files([root], int(min_mb * 1024 ** 2), progress=prog, cancel=cancel)
            if mode == "dupes":
                return files.find_duplicates([root], max(1, int(min_mb * 1024 ** 2)), progress=prog, cancel=cancel)
            if mode == "empty":
                return files.find_empty_folders([root], cancel=cancel)
            return files.find_old_downloads(90)

        def done(res):
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.stop_btn.pack_forget()
            self._fill(mode, res)

        def fail(e):
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.stop_btn.pack_forget()
            self.progress.done(f"Error: {e}")

        self._cancel = self.app.run_task(work, done, fail)

    def _row(self, f: files.FileInfo, checked=False):
        self.tree.add([f.path, format_bytes(f.size), f"{f.age_days} days"], payload=f, checked=checked,
                      sort={"size": f.size, "age": f.age_days})

    def _fill(self, mode, res):
        if mode == "dupes":
            wasted = 0
            for g in res:
                self.tree.add_group(f"{len(g)} identical copies · {format_bytes(g[0].size)} each – the first one is kept")
                for i, f in enumerate(g):
                    self._row(f, checked=i > 0)
                wasted += g[0].size * (len(g) - 1)
            self.progress.done(f"{len(res)} duplicate groups · {format_bytes(wasted)} wasted. "
                               "The extra copies are already selected.")
        elif mode == "empty":
            for p in res:
                self.tree.add([p, "—", ""], payload=files.FileInfo(p, 0, 0), checked=True)
            self.progress.done(f"{len(res)} empty folders.")
        else:
            for f in res:
                self._row(f)
            self.progress.done(f"{len(res)} files · {format_bytes(sum(f.size for f in res))} in total.")
        self._update_total()

    def delete(self):
        sel = self.tree.checked()
        if not sel:
            return
        if not self.confirm("Move to Recycle Bin", f"Move {len(sel)} item(s) to the Recycle Bin?\n"
                                                   "You can restore them from the Recycle Bin if you change your mind."):
            return
        before_disk = disk_free()
        before_size = sum(f.size for f in sel)
        paths = [Path(f.path) for f in sel]
        ok = send_to_recycle_bin(paths)
        if not ok and not IS_WINDOWS:
            messagebox.showinfo("Info", "The Recycle Bin is only available on Windows.", parent=self)
            return
        removed = [f for f in sel if not Path(f.path).exists()]
        self.tree.remove_payloads(removed)
        freed = sum(f.size for f in removed)
        self.app.log.write(f"Disk analyzer: {len(removed)} to Recycle Bin FREED {freed} bytes")
        self.progress.done(f"✓ {len(removed)} item(s) moved to the Recycle Bin ({format_bytes(freed)}).")
        name = dict(self.MODES)[self.mode]
        self.show_report(Report(f"{name} removed", [
            Metric(f"{name} selected", before_size, before_size - freed),
            Metric("Items", len(sel), len(sel) - len(removed), unit="count"),
            disk_metric(before_disk, disk_free()),
        ], ["Files are in the Recycle Bin – the disk space is fully released when you empty it "
            "(Junk Cleaner → Recycle Bin)."]), before=self.tree)

    def _open_location(self, _e=None):
        sel = self.tree.selected_payloads()
        if not sel:
            return
        p = sel[0].path
        if IS_WINDOWS:
            subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])


# ============================================================ Startup

class StartupPage(Page):
    title = "Startup Programs"
    subtitle = "Fewer programs at startup = Windows boots faster. Disabling can be undone at any time."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        FlatButton(bar, "Disable selected", lambda: self._set(False), "danger").pack(side="left")
        FlatButton(bar, "Enable selected", lambda: self._set(True), "success").pack(side="left", padx=8)
        FlatButton(bar, "Refresh", self.on_show, "ghost").pack(side="left")
        self.tree = CheckTree(self.content, [("status", "Status", 100), ("name", "Program", 220),
                                             ("cmd", "Command", 420), ("loc", "Location", 200)], height=15)
        self.tree.pack(fill="both", expand=True)
        self.note = label(self.content, "", T.F_SMALL, T.MUTED, T.BG)
        self.note.pack(fill="x", pady=(8, 0))

    def on_show(self):
        self.tree.clear()
        for it in startup.list_items():
            self.tree.add(["Enabled" if it.enabled else "Disabled", it.name, it.command, it.location],
                          payload=it, tags=() if it.enabled else ("off",))
        if not IS_WINDOWS:
            self.note.configure(text="Available on Windows.")

    def _set(self, enabled: bool):
        targets = self.tree.checked() or self.tree.selected_payloads()
        if not targets:
            return
        before = sum(1 for it in self.tree.payload.values() if it.enabled)
        errors = []
        for it in targets:
            try:
                startup.set_enabled(it, enabled)
            except PermissionError:
                errors.append(f"{it.name}: needs administrator")
            except OSError as e:
                errors.append(f"{it.name}: {e}")
        if errors:
            messagebox.showwarning("Warning", "\n".join(errors), parent=self)
        self.app.log.write(f"Startup: {'enabled' if enabled else 'disabled'} programs")
        self.on_show()
        after = sum(1 for it in self.tree.payload.values() if it.enabled)
        names = ", ".join(it.name for it in targets[:6])
        self.show_report(Report("Startup programs " + ("enabled" if enabled else "disabled"), [
            Metric("Programs that start with Windows", before, after, unit="count"),
        ], [names, "Changes apply from the next restart. Re-enable anything here at any time."]), before=self.tree)


# ============================================================ Quarantine

class QuarantinePage(Page):
    title = "Quarantine"
    subtitle = "Dangerous files are kept here encrypted and cannot run. Restore them or delete them for good."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        FlatButton(bar, "Restore", self.restore, "ghost").pack(side="left")
        FlatButton(bar, "Delete permanently", self.delete, "danger").pack(side="left", padx=8)
        self.tree = CheckTree(self.content, [("name", "Threat", 180), ("path", "Original location", 460),
                                             ("size", "Size", 90), ("date", "Date", 140)], height=18)
        self.tree.pack(fill="both", expand=True)

    def on_show(self):
        self.tree.clear()
        for it in self.app.quarantine.items():
            self.tree.add([it.reason, it.original_path, format_bytes(it.size), it.date_text], payload=it)

    def restore(self):
        sel = self.tree.checked() or self.tree.selected_payloads()
        if sel and self.confirm("Restore", f"Restore {len(sel)} file(s)? Only do this if you are sure they are safe."):
            for it in sel:
                self.app.quarantine.restore(it.id)
            self.on_show()

    def delete(self):
        sel = self.tree.checked() or self.tree.selected_payloads()
        if sel and self.confirm("Delete", f"Permanently delete {len(sel)} file(s) from quarantine?"):
            for it in sel:
                self.app.quarantine.delete(it.id)
            self.on_show()


# ============================================================ History (before / after reports)

class HistoryPage(Page):
    title = "Results History"
    subtitle = "Every cleanup, RAM boost and virus removal with its before / after numbers."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.totals = label(self.content, "", T.F_H2, T.ACCENT, T.BG)
        self.totals.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("date", "Date", 140), ("action", "Action", 200),
                                             ("headline", "What changed", 520)], height=7, checkable=False)
        self.tree.pack(fill="x")
        self.tree.tree.bind("<<TreeviewSelect>>", self._select)
        self.card = BeforeAfter(self.content)
        self.empty = label(self.content, "Nothing yet – run Smart Scan → Fix everything on the Dashboard.",
                           T.F_BODY, T.MUTED, T.BG)

    def on_show(self):
        self.tree.clear()
        reports = self.app.reports.all()
        t = self.app.reports.totals()
        self.totals.configure(text=f"{t['runs']} actions · {format_bytes(t['freed'])} of junk removed · "
                                   f"{t['threats']} threat(s) removed")
        for r in reports:
            self.tree.add([r.date_text, r.action, r.headline], payload=r)
        if reports:
            self.empty.pack_forget()
            self.card.pack(fill="x", pady=(12, 0))
            self.card.show(reports[0])
        else:
            self.card.pack_forget()
            self.empty.pack(fill="x", pady=(12, 0))

    def _select(self, _e=None):
        sel = self.tree.selected_payloads()
        if sel:
            self.card.show(sel[0])


# ============================================================ Settings / log

class SettingsPage(Page):
    title = "Settings & Log"
    subtitle = "Everything MakCleaner does is written to the activity log."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        card = Card(self.content, "SAFETY")
        card.pack(fill="x")
        self.rp = tk.BooleanVar(value=app.settings["restore_point_before_clean"])
        ttk.Checkbutton(card.body, text="Create a Windows restore point before cleaning (as administrator)",
                        variable=self.rp, command=lambda: app.settings.__setitem__("restore_point_before_clean",
                                                                                   self.rp.get())).pack(anchor="w")
        row = tk.Frame(card.body, bg=T.CARD)
        row.pack(fill="x", pady=(10, 0))
        FlatButton(row, "Open MakCleaner folder", self._open_dir, "ghost").pack(side="left")
        FlatButton(row, "Custom signatures (signatures.txt)", self._open_sigs, "ghost").pack(side="left", padx=8)
        label(self.content, "ACTIVITY LOG", (T.FONT, 9, "bold"), T.MUTED, T.BG).pack(fill="x", pady=(18, 6))
        self.text = tk.Text(self.content, bg=T.CARD, fg=T.TEXT, relief="flat", font=("Consolas", 9),
                            height=16, padx=12, pady=10, highlightthickness=1, highlightbackground=T.BORDER)
        self.text.pack(fill="both", expand=True)
        label(self.content, "MakCleaner · open source (MIT) · github.com/m7ak/makcleaner", T.F_SMALL, T.MUTED,
              T.BG).pack(fill="x", pady=(8, 0))

    def on_show(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "\n".join(reversed(self.app.log.tail(300))) or "Nothing yet.")
        self.text.configure(state="disabled")

    def _open_dir(self):
        from ..core.utils import app_data_dir
        if IS_WINDOWS:
            os.startfile(app_data_dir())  # type: ignore[attr-defined]

    def _open_sigs(self):
        from ..core.utils import app_data_dir
        f = app_data_dir() / "signatures.txt"
        if not f.exists():
            f.write_text("# sha256 ThreatName – one per line\n", "utf-8")
        if IS_WINDOWS:
            os.startfile(f)  # type: ignore[attr-defined]
