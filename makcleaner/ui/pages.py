"""All application pages."""
from __future__ import annotations

import os
import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ..core import antivirus, files, junk, memory, startup
from ..core.utils import (IS_WINDOWS, format_bytes, is_admin, relaunch_as_admin,
                          send_to_recycle_bin)
from . import theme as T
from .widgets import Card, CheckTree, FlatButton, ProgressRow, Ring, label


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
        self.content = tk.Frame(self, bg=T.BG)
        self.content.pack(fill="both", expand=True, padx=28, pady=(12, 20))
        self.busy = False

    def on_show(self) -> None:
        pass

    def toolbar(self, parent=None) -> tk.Frame:
        bar = tk.Frame(parent or self.content, bg=T.BG)
        bar.pack(fill="x", pady=(0, 10))
        return bar

    def confirm(self, title: str, text: str) -> bool:
        return messagebox.askyesno(title, text, parent=self)


# ============================================================ Dashboard

class DashboardPage(Page):
    title = "Panou principal"
    subtitle = "Starea PC-ului dintr-o privire. Scanarea inteligentă face totul dintr-un singur click."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.cpu = memory.CpuMeter()
        gauges = Card(self.content)
        gauges.pack(fill="x")
        row = tk.Frame(gauges.body, bg=T.CARD)
        row.pack()
        self.ring_cpu = Ring(row, "Procesor")
        self.ring_ram = Ring(row, "Memorie RAM")
        self.ring_disk = Ring(row, "Disc sistem")
        for r in (self.ring_cpu, self.ring_ram, self.ring_disk):
            r.pack(side="left", padx=34, pady=4)

        cards = tk.Frame(self.content, bg=T.BG)
        cards.pack(fill="x", pady=14)
        for i in range(3):
            cards.columnconfigure(i, weight=1, uniform="c")
        c1 = Card(cards, "PROTECȚIE ANTIVIRUS")
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        self.av_status = label(c1.body, "Se verifică…", T.F_H2)
        self.av_status.pack(fill="x")
        self.av_detail = label(c1.body, "", T.F_SMALL, T.MUTED, wraplength=260)
        self.av_detail.pack(fill="x", pady=(4, 0))

        c2 = Card(cards, "DREPTURI")
        c2.grid(row=0, column=1, sticky="nsew", padx=7)
        admin = is_admin()
        label(c2.body, "Administrator ✓" if admin else "Utilizator standard", T.F_H2,
              T.SUCCESS if admin else T.WARN).pack(fill="x")
        label(c2.body, "Acces complet la curățare și RAM." if admin else
              "Unele zone (Windows Temp, Update, RAM standby) cer administrator.",
              T.F_SMALL, T.MUTED, wraplength=260).pack(fill="x", pady=(4, 8))
        if not admin and IS_WINDOWS:
            FlatButton(c2.body, "Repornește ca administrator", self._elevate, "ghost").pack(anchor="w")

        c3 = Card(cards, "SPAȚIU ELIBERAT TOTAL")
        c3.grid(row=0, column=2, sticky="nsew", padx=(7, 0))
        self.freed_lbl = label(c3.body, "0 B", T.F_BIG, T.ACCENT)
        self.freed_lbl.pack(fill="x")
        label(c3.body, "de când folosești MakCleaner", T.F_SMALL, T.MUTED).pack(fill="x")

        smart = Card(self.content)
        smart.pack(fill="x")
        top = tk.Frame(smart.body, bg=T.CARD)
        top.pack(fill="x")
        txt = tk.Frame(top, bg=T.CARD)
        txt.pack(side="left", fill="x", expand=True)
        label(txt, "Scanare inteligentă", T.F_H2).pack(fill="x")
        label(txt, "Fișiere inutile + viruși + RAM, toate deodată. Vezi rezultatul înainte să ștergi ceva.",
              T.F_SMALL, T.MUTED).pack(fill="x")
        self.fix_btn = FlatButton(top, "Repară tot", self._fix_all, "success", big=True)
        self.scan_btn = FlatButton(top, "Scanează acum", self._smart_scan, "primary", big=True)
        self.scan_btn.pack(side="right")
        self.progress = ProgressRow(smart.body, T.CARD)
        self.progress.pack(fill="x", pady=(12, 0))
        self.summary = tk.Frame(smart.body, bg=T.CARD)
        self.summary.pack(fill="x", pady=(8, 0))
        self._result = None
        self._tick()

    def on_show(self):
        self.freed_lbl.configure(text=format_bytes(self.app.log.total_freed()))
        self.app.run_task(lambda post, c: antivirus.defender_status(), self._show_av)

    def _elevate(self):
        if relaunch_as_admin():
            self.app.root.destroy()

    def _show_av(self, st: dict):
        if not st.get("available"):
            self.av_status.configure(text="Doar scanerul MakCleaner", fg=T.WARN)
            self.av_detail.configure(text=st.get("reason", ""))
            return
        rt = st.get("RealTimeProtectionEnabled")
        age = st.get("AntivirusSignatureAge")
        mode = st.get("AMRunningMode") or ""
        if rt:
            self.av_status.configure(text="Protejat ✓", fg=T.SUCCESS)
        elif "Passive" in str(mode):
            self.av_status.configure(text="Alt antivirus activ", fg=T.ACCENT)
        else:
            self.av_status.configure(text="Protecție în timp real OPRITĂ", fg=T.DANGER)
        details = []
        if age is not None:
            details.append(f"Semnături vechi de {age} zile" if age else "Semnături la zi")
        if st.get("QuickScanAge") is not None:
            details.append(f"ultima scanare acum {st['QuickScanAge']} zile")
        self.av_detail.configure(text=" · ".join(details) or "Microsoft Defender")

    def _tick(self):
        try:
            self.ring_cpu.set(self.cpu.percent())
            m = memory.memory_status()
            self.ring_ram.set(m.percent, f"{format_bytes(m.used)} / {format_bytes(m.total)}")
            d = memory.drives()
            if d:
                root, total, free = d[0]
                self.ring_disk.set(100 * (total - free) / total, f"{format_bytes(free)} liber")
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
        for w in self.summary.winfo_children():
            w.destroy()

        def work(post, cancel):
            cats = [c for c in junk.build_categories() if c.default_on]
            found = junk.scan(cats, lambda n, i, t: post(self.progress.set, f"Fișiere inutile: {n}", 45 * i / max(t, 1)), cancel)
            post(self.progress.set, "Caut viruși în zonele cu risc…", 50)
            det = antivirus.scan(antivirus.quick_scan_paths(),
                                 lambda p, n: post(self.progress.set, f"Viruși: {n} fișiere verificate – {p}", 50 + min(45, n / 2000)),
                                 cancel)
            det += antivirus.defender_threats()
            return found, det, memory.memory_status()

        self.progress.busy("Pornesc scanarea…")
        self.app.run_task(work, self._scan_done, self._failed)

    def _failed(self, e):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.progress.done(f"Eroare: {e}")

    def _scan_done(self, res):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.scan_btn.set_text("Scanează din nou")
        found, det, mem = res
        self._result = res
        self.app.pages["antivirus"].load_detections(det)
        junk_size = sum(c.size for c in found)
        threats = [d for d in det if d.severity == "threat"]
        susp = [d for d in det if d.severity == "suspicious"]
        self.progress.done("Scanare completă.")
        grid = tk.Frame(self.summary, bg=T.CARD)
        grid.pack(fill="x")
        items = [
            ("Fișiere inutile", format_bytes(junk_size), T.WARN if junk_size > 100 * 1024 ** 2 else T.SUCCESS),
            ("Amenințări", str(len(threats)), T.DANGER if threats else T.SUCCESS),
            ("Suspecte (de verificat)", str(len(susp)), T.WARN if susp else T.SUCCESS),
            ("RAM folosită", f"{mem.percent:.0f}%", T.WARN if mem.percent > 70 else T.SUCCESS),
        ]
        for i, (name, val, col) in enumerate(items):
            grid.columnconfigure(i, weight=1)
            f = tk.Frame(grid, bg=T.CARD)
            f.grid(row=0, column=i, sticky="w")
            label(f, val, (T.FONT, 18, "bold"), col).pack(anchor="w")
            label(f, name, T.F_SMALL, T.MUTED).pack(anchor="w")
        if susp:
            label(self.summary, "Fișierele suspecte nu se șterg automat – le găsești în pagina Antivirus.",
                  T.F_SMALL, T.MUTED).pack(fill="x", pady=(8, 0))
        self.fix_btn.pack(side="right", padx=(0, 10))
        self.app.pages["junk"].load_scan(found)

    def _fix_all(self):
        if not self._result or self.busy:
            return
        found, det, _ = self._result
        threats = [d for d in det if d.severity == "threat" and d.engine == "MakCleaner"]
        self.busy = True
        self.fix_btn.set_enabled(False)
        self.scan_btn.set_enabled(False)
        self.progress.busy("Repar…")

        def work(post, cancel):
            self.app.maybe_restore_point(post, self.progress)
            post(self.progress.set, "Curăț fișierele inutile…", 30)
            r = junk.clean(found, lambda n, i, t: post(self.progress.set, f"Curăț: {n}", 30 + 40 * i / max(t, 1)), cancel)
            post(self.progress.set, "Pun amenințările în carantină…", 75)
            q = 0
            for d in threats:
                try:
                    self.app.quarantine.add(Path(d.path), d.name)
                    q += 1
                except OSError:
                    pass
            if any(d.engine == "Defender" and d.severity == "threat" for d in det):
                antivirus.defender_remove_all()
            post(self.progress.set, "Optimizez RAM…", 90)
            m = memory.optimize_ram()
            return r, q, m

        def done(res):
            r, q, m = res
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.fix_btn.set_enabled(True)
            self.fix_btn.pack_forget()
            self.app.log.write(f"Repară tot: FREED {r['freed']} bytes, {q} în carantină, RAM +{m['freed']}")
            self.progress.done(f"Gata! Eliberat {format_bytes(r['freed'])} pe disc, {format_bytes(m['freed'])} RAM, "
                               f"{q} amenințări în carantină.")
            self.freed_lbl.configure(text=format_bytes(self.app.log.total_freed()))
            self._result = None

        self.app.run_task(work, done, self._failed)


# ============================================================ Junk cleaner

class JunkPage(Page):
    title = "Curățare fișiere inutile"
    subtitle = "Temp, cache-uri, log-uri, crash dumps, update-uri vechi, coș. Fișierele folosite acum sunt sărite automat."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        self.scan_btn = FlatButton(bar, "Scanează", self.scan)
        self.scan_btn.pack(side="left")
        self.clean_btn = FlatButton(bar, "Curăță selectate", self.clean, "success")
        self.clean_btn.pack(side="left", padx=8)
        self.total = label(bar, "", T.F_H2, T.ACCENT, T.BG)
        self.total.pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("name", "Categorie", 260), ("size", "Mărime", 100),
                                             ("count", "Fișiere", 80), ("desc", "Detalii", 380)], height=16)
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
                desc = ("🔒 necesită administrator · " if locked else "") + c.description
                self.tree.add([c.name, c.size_text if c.special != "dns" else "—",
                               c.count if c.special != "dns" else "—", desc],
                              payload=c, checked=c.default_on and not locked,
                              tags=("off",) if locked else ())
        self._scanned = True
        self._update_total()

    def _update_total(self):
        sel = self.tree.checked()
        self.total.configure(text=f"Selectat: {format_bytes(sum(c.size for c in sel))}" if sel else "")

    def scan(self):
        if self.busy:
            return
        self.busy = True
        self.scan_btn.set_enabled(False)
        self.progress.busy("Scanez…")

        def work(post, cancel):
            return junk.scan(junk.build_categories(),
                             lambda n, i, t: post(self.progress.set, f"Scanez: {n}", 100 * i / max(t, 1)), cancel)

        def done(found):
            self.busy = False
            self.scan_btn.set_enabled(True)
            self.load_scan(found)
            self.progress.done(f"Găsit {format_bytes(sum(c.size for c in found))} în {len(found)} categorii.")

        self.app.run_task(work, done, self._fail)

    def _fail(self, e):
        self.busy = False
        self.scan_btn.set_enabled(True)
        self.clean_btn.set_enabled(True)
        self.progress.done(f"Eroare: {e}")

    def clean(self):
        sel = self.tree.checked()
        if not sel or self.busy:
            return
        if not self.confirm("Curățare", f"Ștergi {format_bytes(sum(c.size for c in sel))} din {len(sel)} categorii?"):
            return
        self.busy = True
        self.clean_btn.set_enabled(False)
        self.progress.busy("Curăț…")

        def work(post, cancel):
            self.app.maybe_restore_point(post, self.progress)
            return junk.clean(sel, lambda n, i, t: post(self.progress.set, f"Curăț: {n}", 100 * i / max(t, 1)), cancel)

        def done(r):
            self.busy = False
            self.clean_btn.set_enabled(True)
            self.app.log.write(f"Curățare: FREED {r['freed']} bytes, {r['deleted']} elemente, {r['skipped']} în uz")
            self.progress.done(f"Eliberat {format_bytes(r['freed'])} · {r['deleted']} elemente șterse"
                               + (f" · {r['skipped']} în uz (sărite)" if r["skipped"] else ""))
            self._scanned = False
            self.scan()

        self.app.run_task(work, done, self._fail)


# ============================================================ RAM

class RamPage(Page):
    title = "Optimizare RAM"
    subtitle = "Eliberează memoria ținută degeaba de programe. Nu închide nimic și nu pierzi date."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        top = Card(self.content)
        top.pack(fill="x")
        row = tk.Frame(top.body, bg=T.CARD)
        row.pack(fill="x")
        self.ring = Ring(row, "RAM folosită", size=170, width=14)
        self.ring.pack(side="left", padx=(10, 30))
        info = tk.Frame(row, bg=T.CARD)
        info.pack(side="left", fill="both", expand=True)
        self.info = label(info, "", T.F_H2)
        self.info.pack(fill="x", pady=(18, 4))
        self.result = label(info, "", T.F_BODY, T.SUCCESS)
        self.result.pack(fill="x", pady=(0, 12))
        self.standby = tk.BooleanVar(value=True)
        ttk.Checkbutton(info, text="Golește și memoria cache „standby” (necesită administrator)",
                        variable=self.standby).pack(anchor="w", pady=(0, 12))
        self.btn = FlatButton(info, "Optimizează RAM acum", self.optimize, big=True)
        self.btn.pack(anchor="w")
        label(self.content, "PROGRAME CARE FOLOSESC CEA MAI MULTĂ MEMORIE", (T.FONT, 9, "bold"),
              T.MUTED, T.BG).pack(fill="x", pady=(18, 6))
        self.tree = CheckTree(self.content, [("name", "Proces", 300), ("pid", "PID", 80), ("mem", "Memorie", 120)],
                              height=10, checkable=False)
        self.tree.pack(fill="both", expand=True)
        bar = self.toolbar()
        FlatButton(bar, "Închide procesul selectat", self.kill, "ghost").pack(side="left", pady=(10, 0))
        self._refresh_job = None

    def on_show(self):
        self.refresh()

    def refresh(self):
        m = memory.memory_status()
        self.ring.set(m.percent)
        self.info.configure(text=f"{format_bytes(m.used)} folosiți din {format_bytes(m.total)} · "
                                 f"{format_bytes(m.available)} liberi")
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
        self.result.configure(text="Optimizez…", fg=T.MUTED)

        def done(r):
            self.busy = False
            self.btn.set_enabled(True)
            self.app.log.write(f"RAM: +{r['freed']} bytes, {r['processes']} procese")
            extra = " · cache standby golit" if r["standby_purged"] else ""
            self.result.configure(text=f"✓ Eliberat {format_bytes(r['freed'])} din {r['processes']} procese{extra}",
                                  fg=T.SUCCESS)
            self.refresh()

        def fail(e):
            self.busy = False
            self.btn.set_enabled(True)
            self.result.configure(text=f"Eroare: {e}", fg=T.DANGER)

        self.app.run_task(lambda post, c: memory.optimize_ram(self.standby.get()), done, fail)

    def kill(self):
        sel = self.tree.selected_payloads()
        if not sel:
            return
        pid, name = sel[0]
        if not self.confirm("Închide proces", f"Închizi „{name}” (PID {pid})? Datele nesalvate din el se pierd."):
            return
        try:
            if IS_WINDOWS:
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, creationflags=0x08000000)
            else:
                os.kill(pid, 15)
        except Exception as e:
            messagebox.showerror("Eroare", str(e), parent=self)
        self.refresh()


# ============================================================ Antivirus

class AntivirusPage(Page):
    title = "Antivirus"
    subtitle = "Microsoft Defender (motor complet, actualizat zilnic) + scanerul MakCleaner (semnături și euristici)."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        status = Card(self.content)
        status.pack(fill="x")
        srow = tk.Frame(status.body, bg=T.CARD)
        srow.pack(fill="x")
        self.status = label(srow, "Se verifică Microsoft Defender…", T.F_H2)
        self.status.pack(side="left")
        FlatButton(srow, "Actualizează semnăturile", self.update_sigs, "ghost").pack(side="right")

        bar = self.toolbar()
        bar.pack_configure(pady=(14, 10))
        self.btns = [
            FlatButton(bar, "Scanare rapidă", lambda: self.scan("quick")),
            FlatButton(bar, "Scanare completă", lambda: self.scan("full"), "ghost"),
            FlatButton(bar, "Scanează un folder…", lambda: self.scan("custom"), "ghost"),
        ]
        for b in self.btns:
            b.pack(side="left", padx=(0, 8))
        self.stop_btn = FlatButton(bar, "Oprește", self.stop, "danger")
        self.defender_var = tk.BooleanVar(value=IS_WINDOWS)
        if IS_WINDOWS:
            tk.Checkbutton(bar, text="include Microsoft Defender", variable=self.defender_var, bg=T.BG, fg=T.MUTED,
                           selectcolor=T.CARD, activebackground=T.BG, activeforeground=T.TEXT,
                           font=T.F_SMALL, bd=0).pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("sev", "Tip", 100), ("name", "Amenințare", 190),
                                             ("path", "Fișier", 420), ("engine", "Motor", 100)], height=12)
        self.tree.pack(fill="both", expand=True)
        self.detail = label(self.content, "", T.F_SMALL, T.MUTED, T.BG)
        self.detail.pack(fill="x", pady=(6, 0))
        self.tree.tree.bind("<<TreeviewSelect>>", self._show_detail)
        actions = self.toolbar()
        actions.pack_configure(pady=(10, 0))
        FlatButton(actions, "Carantină pentru selectate", self.quarantine_sel, "success").pack(side="left")
        FlatButton(actions, "Șterge definitiv", self.delete_sel, "danger").pack(side="left", padx=8)
        FlatButton(actions, "Ignoră", self.ignore_sel, "ghost").pack(side="left")
        if IS_WINDOWS:
            FlatButton(actions, "Elimină cu Defender", self.defender_remove, "ghost").pack(side="right")
        self._cancel = None

    def on_show(self):
        self.app.run_task(lambda post, c: antivirus.defender_status(), self._status)

    def _status(self, st):
        if not st.get("available"):
            self.status.configure(text=f"⚠ {st.get('reason', 'Defender indisponibil')} – folosesc doar scanerul MakCleaner.",
                                  fg=T.WARN)
            self.defender_var.set(False)
            return
        rt = st.get("RealTimeProtectionEnabled")
        age = st.get("AntivirusSignatureAge")
        txt = "✓ Microsoft Defender activ" if rt else "⚠ Protecția în timp real Defender este oprită"
        if age is not None:
            txt += f" · semnături vechi de {age} zile" if age else " · semnături la zi"
        self.status.configure(text=txt, fg=T.SUCCESS if rt else T.WARN)

    def load_detections(self, det: list[antivirus.Detection]):
        self.tree.clear()
        order = {"threat": 0, "suspicious": 1, "resolved": 2}
        labels = {"threat": "AMENINȚARE", "suspicious": "Suspect", "resolved": "Eliminat ✓"}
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
            self.progress.set("Se oprește…")

    def scan(self, kind: str):
        if self.busy:
            return
        target = None
        if kind == "custom":
            target = filedialog.askdirectory(parent=self, title="Alege folderul de scanat")
            if not target:
                return
        paths = {"quick": antivirus.quick_scan_paths, "full": antivirus.full_scan_paths}.get(kind, lambda: [Path(target)])()
        use_def = self.defender_var.get()
        self._set_busy(True)
        self.tree.clear()
        self.progress.busy("Scanez…")

        def work(post, cancel):
            det = antivirus.scan(paths, lambda p, n: post(self.progress.set, f"{n:,} fișiere verificate · {p}"), cancel)
            if use_def and not cancel():
                post(self.progress.busy, f"Microsoft Defender scanează ({'complet – poate dura mult' if kind == 'full' else kind})…")
                antivirus.defender_scan(kind, target)
                det += antivirus.defender_threats()
            return det

        def done(det):
            self._set_busy(False)
            self.load_detections(det)
            threats = sum(d.severity == "threat" for d in det)
            susp = sum(d.severity == "suspicious" for d in det)
            resolved = sum(d.severity == "resolved" for d in det)
            self.app.log.write(f"Scanare antivirus {kind}: {threats} amenințări, {susp} suspecte, {resolved} deja eliminate")
            if not threats and not susp:
                extra = f" ({resolved} amenințări vechi, deja eliminate de Defender)" if resolved else ""
                self.progress.done(f"✓ Nicio amenințare activă. PC-ul e curat.{extra}")
            else:
                self.progress.done(f"Găsit: {threats} amenințări active, {susp} fișiere suspecte"
                                   + (f", {resolved} deja eliminate de Defender." if resolved else "."))

        def fail(e):
            self._set_busy(False)
            self.progress.done(f"Eroare: {e}")

        self._cancel = self.app.run_task(work, done, fail)

    def update_sigs(self):
        self.progress.busy("Actualizez semnăturile Defender…")
        self.app.run_task(lambda post, c: antivirus.defender_update(),
                          lambda r: (self.progress.done("✓ Semnături actualizate." if r[0] else f"Nu s-a putut: {r[1]}"),
                                     self.on_show()),
                          lambda e: self.progress.done(f"Eroare: {e}"))

    def _targets(self):
        items = [d for d in (self.tree.checked() or self.tree.selected_payloads()) if d.severity != "resolved"]
        mine = [d for d in items if d.engine == "MakCleaner"]
        if len(mine) < len(items):
            messagebox.showinfo("Defender", "Amenințările găsite de Microsoft Defender sunt eliminate automat de "
                                "Defender. Pentru cele active rămase folosește butonul de mai jos.", parent=self)
            if self.confirm("Defender", "Rulez acum eliminarea amenințărilor active din Defender?"):
                self.app.run_task(lambda p, c: antivirus.defender_remove_all(),
                                  lambda r: self.progress.done("Defender: " + ("✓ eliminate" if r[0] else r[1])))
        return mine

    def quarantine_sel(self):
        items = self._targets()
        done = []
        for d in items:
            try:
                self.app.quarantine.add(Path(d.path), d.name)
                done.append(d)
            except OSError as e:
                messagebox.showerror("Eroare", f"{d.path}\n{e}", parent=self)
        if done:
            self.tree.remove_payloads(done)
            self.app.log.write(f"Carantină: {len(done)} fișiere")
            self.progress.done(f"✓ {len(done)} fișiere mutate în carantină (le poți restaura din pagina Carantină).")

    def delete_sel(self):
        items = self._targets()
        if not items or not self.confirm("Ștergere definitivă", f"Ștergi definitiv {len(items)} fișiere? Nu se pot recupera."):
            return
        done = []
        for d in items:
            try:
                os.remove(d.path)
                done.append(d)
            except OSError as e:
                messagebox.showerror("Eroare", f"{d.path}\n{e}", parent=self)
        self.tree.remove_payloads(done)
        self.app.log.write(f"Antivirus: {len(done)} fișiere șterse definitiv")

    def defender_remove(self):
        self.progress.busy("Microsoft Defender elimină amenințările active…")

        def done(r):
            self.progress.done("✓ Defender a eliminat amenințările active." if r[0] else f"Defender: {r[1] or 'eroare'}")
            self.load_detections([d for d in self.tree.payload.values() if d.engine != "Defender"]
                                 + antivirus.defender_threats())

        self.app.run_task(lambda p, c: antivirus.defender_remove_all(), done,
                          lambda e: self.progress.done(f"Eroare: {e}"))

    def ignore_sel(self):
        self.tree.remove_payloads(self.tree.checked() or self.tree.selected_payloads())


# ============================================================ Files (disk analyzer)

class FilesPage(Page):
    title = "Analiză disc"
    subtitle = "Scanează toate fișierele: cele mari, duplicate, foldere goale și descărcări vechi. Ștergerea merge în Coș."

    MODES = [("large", "Fișiere mari"), ("dupes", "Duplicate"), ("empty", "Foldere goale"), ("old", "Descărcări vechi")]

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
        label(bar, "Unde:", T.F_BODY, T.MUTED, T.BG).pack(side="left")
        roots = [str(Path.home())] + [d[0] for d in memory.drives()]
        self.root_var = tk.StringVar(value=roots[0])
        ttk.Combobox(bar, textvariable=self.root_var, values=roots, width=34).pack(side="left", padx=6)
        FlatButton(bar, "…", self._browse, "ghost").pack(side="left")
        label(bar, "  Minim (MB):", T.F_BODY, T.MUTED, T.BG).pack(side="left")
        self.min_var = tk.StringVar(value=str(app.settings["large_file_min_mb"]))
        tk.Entry(bar, textvariable=self.min_var, width=6, bg=T.SIDEBAR, fg=T.TEXT, insertbackground=T.TEXT,
                 relief="flat", font=T.F_BODY).pack(side="left", padx=6, ipady=4)
        self.scan_btn = FlatButton(bar, "Scanează", self.scan)
        self.scan_btn.pack(side="left", padx=8)
        self.stop_btn = FlatButton(bar, "Oprește", lambda: self._cancel and self._cancel.set(), "danger")
        self.total = label(bar, "", T.F_H2, T.ACCENT, T.BG)
        self.total.pack(side="right")
        self.progress = ProgressRow(self.content)
        self.progress.pack(fill="x", pady=(0, 10))
        self.tree = CheckTree(self.content, [("path", "Fișier", 560), ("size", "Mărime", 100), ("age", "Vârstă", 90)],
                              height=15)
        self.tree.pack(fill="both", expand=True)
        self.tree.on_change = self._update_total
        self.tree.tree.bind("<Double-1>", self._open_location)
        actions = self.toolbar()
        actions.pack_configure(pady=(10, 0))
        FlatButton(actions, "Mută selectatele în Coș", self.delete, "danger").pack(side="left")
        FlatButton(actions, "Deschide locația", self._open_location, "ghost").pack(side="left", padx=8)
        label(actions, "Dublu-click = deschide în Explorer", T.F_SMALL, T.MUTED, T.BG).pack(side="right")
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
        self.progress.set("")

    def _browse(self):
        d = filedialog.askdirectory(parent=self)
        if d:
            self.root_var.set(d)

    def _update_total(self):
        sel = self.tree.checked()
        size = sum(f.size for f in sel if isinstance(f, files.FileInfo))
        self.total.configure(text=f"{len(sel)} selectate · {format_bytes(size)}" if sel else "")

    def scan(self):
        if self.busy:
            return
        root = Path(self.root_var.get())
        if not root.exists():
            messagebox.showerror("Eroare", "Folderul nu există.", parent=self)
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
        self.progress.busy("Scanez toate fișierele…")
        prog = lambda p, n: self.app.post(self.progress.set, f"{n:,} fișiere · {p}")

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
            self.progress.done(f"Eroare: {e}")

        self._cancel = self.app.run_task(work, done, fail)

    def _row(self, f: files.FileInfo, checked=False):
        self.tree.add([f.path, format_bytes(f.size), f"{f.age_days} zile"], payload=f, checked=checked,
                      sort={"size": f.size, "age": f.age_days})

    def _fill(self, mode, res):
        if mode == "dupes":
            wasted = 0
            for g in res:
                self.tree.add_group(f"{len(g)} copii identice · {format_bytes(g[0].size)} fiecare – se păstrează prima")
                for i, f in enumerate(g):
                    self._row(f, checked=i > 0)
                wasted += g[0].size * (len(g) - 1)
            self.progress.done(f"{len(res)} grupuri de duplicate · {format_bytes(wasted)} irosiți. "
                               "Copiile în plus sunt deja bifate.")
        elif mode == "empty":
            for p in res:
                self.tree.add([p, "—", ""], payload=files.FileInfo(p, 0, 0), checked=True)
            self.progress.done(f"{len(res)} foldere goale.")
        else:
            for f in res:
                self._row(f)
            self.progress.done(f"{len(res)} fișiere · {format_bytes(sum(f.size for f in res))} în total.")
        self._update_total()

    def delete(self):
        sel = self.tree.checked()
        if not sel:
            return
        if not self.confirm("Mută în Coș", f"Muți {len(sel)} elemente în Coșul de gunoi?\n"
                                           "Le poți recupera din Coș dacă te răzgândești."):
            return
        paths = [Path(f.path) for f in sel]
        ok = send_to_recycle_bin(paths)
        if not ok and not IS_WINDOWS:
            messagebox.showinfo("Info", "Coșul de gunoi e disponibil doar pe Windows.", parent=self)
            return
        removed = [f for f in sel if not Path(f.path).exists()]
        self.tree.remove_payloads(removed)
        freed = sum(f.size for f in removed)
        self.app.log.write(f"Analiză disc: {len(removed)} în Coș FREED {freed} bytes")
        self.progress.done(f"✓ {len(removed)} elemente mutate în Coș ({format_bytes(freed)}).")

    def _open_location(self, _e=None):
        sel = self.tree.selected_payloads()
        if not sel:
            return
        p = sel[0].path
        if IS_WINDOWS:
            subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])


# ============================================================ Startup

class StartupPage(Page):
    title = "Programe la pornire"
    subtitle = "Mai puține programe la pornire = Windows pornește mai repede. Dezactivarea se poate anula oricând."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        FlatButton(bar, "Dezactivează selectate", lambda: self._set(False), "danger").pack(side="left")
        FlatButton(bar, "Activează selectate", lambda: self._set(True), "success").pack(side="left", padx=8)
        FlatButton(bar, "Reîmprospătează", self.on_show, "ghost").pack(side="left")
        self.tree = CheckTree(self.content, [("status", "Stare", 100), ("name", "Program", 220),
                                             ("cmd", "Comandă", 420), ("loc", "Locație", 200)], height=18)
        self.tree.pack(fill="both", expand=True)
        self.note = label(self.content, "", T.F_SMALL, T.MUTED, T.BG)
        self.note.pack(fill="x", pady=(8, 0))

    def on_show(self):
        self.tree.clear()
        for it in startup.list_items():
            self.tree.add(["Activ" if it.enabled else "Dezactivat", it.name, it.command, it.location],
                          payload=it, tags=() if it.enabled else ("off",))
        if not IS_WINDOWS:
            self.note.configure(text="Disponibil pe Windows.")

    def _set(self, enabled: bool):
        errors = []
        for it in self.tree.checked() or self.tree.selected_payloads():
            try:
                startup.set_enabled(it, enabled)
            except PermissionError:
                errors.append(f"{it.name}: necesită administrator")
            except OSError as e:
                errors.append(f"{it.name}: {e}")
        if errors:
            messagebox.showwarning("Atenție", "\n".join(errors), parent=self)
        self.app.log.write(f"Pornire: {'activat' if enabled else 'dezactivat'} programe")
        self.on_show()


# ============================================================ Quarantine

class QuarantinePage(Page):
    title = "Carantină"
    subtitle = "Fișierele periculoase sunt ținute aici criptat, nu pot rula. Le poți restaura sau șterge definitiv."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = self.toolbar()
        FlatButton(bar, "Restaurează", self.restore, "ghost").pack(side="left")
        FlatButton(bar, "Șterge definitiv", self.delete, "danger").pack(side="left", padx=8)
        self.tree = CheckTree(self.content, [("name", "Amenințare", 180), ("path", "Locație originală", 460),
                                             ("size", "Mărime", 90), ("date", "Data", 140)], height=18)
        self.tree.pack(fill="both", expand=True)

    def on_show(self):
        self.tree.clear()
        for it in self.app.quarantine.items():
            self.tree.add([it.reason, it.original_path, format_bytes(it.size), it.date_text], payload=it)

    def restore(self):
        sel = self.tree.checked() or self.tree.selected_payloads()
        if sel and self.confirm("Restaurare", f"Restaurezi {len(sel)} fișiere? Fă asta doar dacă ești sigur că sunt sigure."):
            for it in sel:
                self.app.quarantine.restore(it.id)
            self.on_show()

    def delete(self):
        sel = self.tree.checked() or self.tree.selected_payloads()
        if sel and self.confirm("Ștergere", f"Ștergi definitiv {len(sel)} fișiere din carantină?"):
            for it in sel:
                self.app.quarantine.delete(it.id)
            self.on_show()


# ============================================================ Settings / log

class SettingsPage(Page):
    title = "Setări & jurnal"
    subtitle = "Tot ce face MakCleaner este scris în jurnal."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        card = Card(self.content, "SIGURANȚĂ")
        card.pack(fill="x")
        self.rp = tk.BooleanVar(value=app.settings["restore_point_before_clean"])
        ttk.Checkbutton(card.body, text="Creează punct de restaurare Windows înainte de curățare (ca administrator)",
                        variable=self.rp, command=lambda: app.settings.__setitem__("restore_point_before_clean",
                                                                                   self.rp.get())).pack(anchor="w")
        row = tk.Frame(card.body, bg=T.CARD)
        row.pack(fill="x", pady=(10, 0))
        FlatButton(row, "Deschide folderul MakCleaner", self._open_dir, "ghost").pack(side="left")
        FlatButton(row, "Semnături proprii (signatures.txt)", self._open_sigs, "ghost").pack(side="left", padx=8)
        label(self.content, "JURNAL DE ACTIVITATE", (T.FONT, 9, "bold"), T.MUTED, T.BG).pack(fill="x", pady=(18, 6))
        self.text = tk.Text(self.content, bg=T.CARD, fg=T.TEXT, relief="flat", font=("Consolas", 9),
                            height=16, padx=12, pady=10, highlightthickness=1, highlightbackground=T.BORDER)
        self.text.pack(fill="both", expand=True)
        label(self.content, "MakCleaner · open source (MIT) · github.com/m7ak/makcleaner", T.F_SMALL, T.MUTED,
              T.BG).pack(fill="x", pady=(8, 0))

    def on_show(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "\n".join(reversed(self.app.log.tail(300))) or "Nimic încă.")
        self.text.configure(state="disabled")

    def _open_dir(self):
        from ..core.utils import app_data_dir
        if IS_WINDOWS:
            os.startfile(app_data_dir())  # type: ignore[attr-defined]

    def _open_sigs(self):
        from ..core.utils import app_data_dir
        f = app_data_dir() / "signatures.txt"
        if not f.exists():
            f.write_text("# sha256 NumeAmenintare – câte una pe linie\n", "utf-8")
        if IS_WINDOWS:
            os.startfile(f)  # type: ignore[attr-defined]
