"""Reusable widgets: flat buttons, cards, ring gauges, check-box tree."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any, Callable

from . import theme as T


class FlatButton(tk.Label):
    """Rounded-looking flat button with hover states (tk.Button can't be styled well on Windows)."""

    KINDS = {
        "primary": (T.ACCENT, T.ACCENT_HOVER, "#ffffff"),
        "success": (T.SUCCESS, "#4fe095", "#0b1a12"),
        "danger": (T.DANGER, "#ff7a87", "#ffffff"),
        "ghost": (T.CARD_HOVER, T.BORDER, T.TEXT),
    }

    def __init__(self, parent, text: str, command: Callable[[], Any] | None = None,
                 kind: str = "primary", big: bool = False, **kw):
        self._bg, self._hover, fg = self.KINDS[kind]
        font = (T.FONT, 12, "bold") if big else (T.FONT, 10, "bold")
        pad = (26, 12) if big else (16, 7)
        super().__init__(parent, text=text, bg=self._bg, fg=fg, font=font, cursor="hand2",
                         padx=pad[0], pady=pad[1], **kw)
        self._command = command
        self._enabled = True
        self.bind("<Enter>", lambda e: self._enabled and self.configure(bg=self._hover))
        self.bind("<Leave>", lambda e: self.configure(bg=self._bg if self._enabled else T.BORDER))
        self.bind("<Button-1>", self._click)

    def _click(self, _e=None):
        if self._enabled and self._command:
            self._command()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self.configure(bg=self._bg if enabled else T.BORDER, cursor="hand2" if enabled else "arrow",
                       fg=self.cget("fg"))

    def set_text(self, text: str) -> None:
        self.configure(text=text)


class Card(tk.Frame):
    def __init__(self, parent, title: str | None = None, padding: int = 16, **kw):
        super().__init__(parent, bg=T.CARD, highlightthickness=1, highlightbackground=T.BORDER, **kw)
        self.body = tk.Frame(self, bg=T.CARD)
        self.body.pack(fill="both", expand=True, padx=padding, pady=padding)
        if title:
            tk.Label(self.body, text=title, bg=T.CARD, fg=T.MUTED, font=(T.FONT, 9, "bold"),
                     anchor="w").pack(fill="x", pady=(0, 6))


class Ring(tk.Canvas):
    """Circular percentage gauge."""

    def __init__(self, parent, label: str, size: int = 150, width: int = 12, bg: str = T.CARD):
        super().__init__(parent, width=size, height=size, bg=bg, highlightthickness=0)
        self.size, self.w, self.label = size, width, label
        self.set(0, "")

    def set(self, percent: float, sub: str = "") -> None:
        self.delete("all")
        s, w = self.size, self.w
        color = T.SUCCESS if percent < 60 else T.WARN if percent < 85 else T.DANGER
        self.create_oval(w, w, s - w, s - w, outline=T.BORDER, width=w)
        if percent > 0:
            self.create_arc(w, w, s - w, s - w, start=90, extent=-3.6 * min(percent, 99.9),
                            style="arc", outline=color, width=w)
        self.create_text(s / 2, s / 2 - 8, text=f"{percent:.0f}%", fill=T.TEXT, font=(T.FONT, 20, "bold"))
        self.create_text(s / 2, s / 2 + 18, text=self.label, fill=T.MUTED, font=T.F_SMALL)
        if sub:
            self.create_text(s / 2, s / 2 + 34, text=sub, fill=T.MUTED, font=(T.FONT, 8))


class CheckTree(tk.Frame):
    """Treeview with a check-box first column, scrollbar and attached payload objects."""

    ON, OFF = "☑", "☐"

    def __init__(self, parent, columns: list[tuple[str, str, int]], height: int = 12, checkable: bool = True):
        super().__init__(parent, bg=T.CARD)
        self.checkable = checkable
        cols = ["chk"] + [c[0] for c in columns] if checkable else [c[0] for c in columns]
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=height, selectmode="extended")
        if checkable:
            self.tree.heading("chk", text="✓", command=self.toggle_all)
            self.tree.column("chk", width=36, minwidth=36, stretch=False, anchor="center")
        for key, title, width in columns:
            self.tree.heading(key, text=title, command=lambda k=key: self._sort(k))
            self.tree.column(key, width=width, minwidth=60, stretch=width >= 250,
                             anchor="e" if title.lower() in ("size", "memory", "age", "before", "after", "change") else "w")
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview, style="Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.tag_configure("group", foreground=T.MUTED, font=(T.FONT, 9, "bold"))
        self.tree.tag_configure("threat", foreground=T.DANGER)
        self.tree.tag_configure("suspicious", foreground=T.WARN)
        self.tree.tag_configure("off", foreground=T.MUTED)
        self.tree.tag_configure("resolved", foreground=T.SUCCESS)
        self.payload: dict[str, Any] = {}
        self.sort_keys: dict[str, dict[str, Any]] = {}
        self._checked: set[str] = set()
        self._sort_desc: dict[str, bool] = {}
        self.on_change: Callable[[], None] | None = None
        if checkable:
            self.tree.bind("<Button-1>", self._click, add="+")
            self.tree.bind("<space>", lambda e: self._toggle_selection())

    # -- data
    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.payload.clear()
        self.sort_keys.clear()
        self._checked.clear()
        self._changed()

    def add(self, values: list[Any], payload: Any = None, checked: bool = False, tags: tuple = (),
            sort: dict[str, Any] | None = None) -> str:
        vals = ([self.ON if checked else self.OFF] if self.checkable else []) + list(values)
        iid = self.tree.insert("", "end", values=vals, tags=tags)
        if payload is not None:
            self.payload[iid] = payload
        if sort:
            self.sort_keys[iid] = sort
        if checked:
            self._checked.add(iid)
        return iid

    def add_group(self, title: str) -> str:
        vals = ([""] if self.checkable else []) + [title]
        return self.tree.insert("", "end", values=vals, tags=("group",))

    def checked(self) -> list[Any]:
        order = self.tree.get_children()
        return [self.payload[i] for i in order if i in self._checked and i in self.payload]

    def selected_payloads(self) -> list[Any]:
        return [self.payload[i] for i in self.tree.selection() if i in self.payload]

    def remove_payloads(self, items: list[Any]) -> None:
        ids = {id(x) for x in items}
        for iid, p in list(self.payload.items()):
            if id(p) in ids:
                self.tree.delete(iid)
                self.payload.pop(iid, None)
                self._checked.discard(iid)
        self._changed()

    def set_checked(self, iid: str, on: bool) -> None:
        if iid not in self.payload:
            return
        (self._checked.add if on else self._checked.discard)(iid)
        self.tree.set(iid, "chk", self.ON if on else self.OFF)

    # -- interaction
    def _changed(self):
        if self.on_change:
            self.on_change()

    def _click(self, event):
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if iid:
            self.set_checked(iid, iid not in self._checked)
            self._changed()
            return "break"

    def _toggle_selection(self):
        for iid in self.tree.selection():
            self.set_checked(iid, iid not in self._checked)
        self._changed()

    def toggle_all(self):
        ids = [i for i in self.tree.get_children() if i in self.payload]
        turn_on = len(self._checked) < len(ids)
        for iid in ids:
            self.set_checked(iid, turn_on)
        self._changed()

    def _sort(self, key: str):
        ids = [i for i in self.tree.get_children() if i in self.payload]
        if len(ids) != len(self.tree.get_children()):
            return  # grouped lists keep their order
        desc = not self._sort_desc.get(key, False)
        self._sort_desc[key] = desc

        def k(i):
            if i in self.sort_keys and key in self.sort_keys[i]:
                return self.sort_keys[i][key]
            return str(self.tree.set(i, key)).lower()
        for idx, iid in enumerate(sorted(ids, key=k, reverse=desc)):
            self.tree.move(iid, "", idx)


def label(parent, text: str = "", font=T.F_BODY, fg=T.TEXT, bg=T.CARD, **kw) -> tk.Label:
    return tk.Label(parent, text=text, font=font, fg=fg, bg=bg, anchor="w", justify="left", **kw)


class ProgressRow(tk.Frame):
    """Status text + progress bar, hidden while idle."""

    def __init__(self, parent, bg=T.BG):
        super().__init__(parent, bg=bg)
        self.text = label(self, "", T.F_SMALL, T.MUTED, bg)
        self.text.pack(fill="x")
        self.bar = ttk.Progressbar(self, style="Accent.Horizontal.TProgressbar", mode="determinate")
        self.bar.pack(fill="x", pady=(4, 0))

    def busy(self, text: str) -> None:
        self.text.configure(text=text)
        self.bar.configure(mode="indeterminate")
        self.bar.start(12)

    def set(self, text: str, value: float | None = None) -> None:
        self.text.configure(text=text[:140])
        if value is not None:
            self.bar.stop()
            self.bar.configure(mode="determinate", value=value)

    def done(self, text: str) -> None:
        self.bar.stop()
        self.bar.configure(mode="determinate", value=100)
        self.text.configure(text=text)


class BeforeAfter(tk.Frame):
    """Results card: every metric with a before bar, an after bar and the change.

    Makes it obvious what an action actually did to the PC.
    """

    BAR_W = 230

    def __init__(self, parent, bg=T.CARD):
        super().__init__(parent, bg=bg, highlightthickness=1, highlightbackground=T.BORDER)
        self._bg = bg
        self.inner = tk.Frame(self, bg=bg)
        self.inner.pack(fill="both", expand=True, padx=18, pady=14)

    def show(self, report) -> None:
        for w in self.inner.winfo_children():
            w.destroy()
        bg = self._bg
        head = tk.Frame(self.inner, bg=bg)
        head.pack(fill="x", pady=(0, 10))
        label(head, "RESULTS · BEFORE vs AFTER", (T.FONT, 9, "bold"), T.MUTED, bg).pack(side="left")
        label(head, report.date_text, T.F_SMALL, T.MUTED, bg).pack(side="right")
        label(self.inner, f"✓ {report.action}", T.F_H2, T.SUCCESS, bg).pack(fill="x", pady=(0, 8))
        grid = tk.Frame(self.inner, bg=bg)
        grid.pack(fill="x")
        for col, (title, w) in enumerate((("", 170), ("Before", 0), ("After", 0), ("Change", 140))):
            if title:
                label(grid, title.upper(), (T.FONT, 8, "bold"), T.MUTED, bg).grid(row=0, column=col, sticky="w", padx=6)
        for row, m in enumerate(report.metrics, start=1):
            label(grid, m.label, T.F_BODY, T.TEXT, bg).grid(row=row, column=0, sticky="w", padx=6, pady=5)
            top = max(m.before, m.after, 1)
            self._bar(grid, m.before / top, m.before_text, T.MUTED).grid(row=row, column=1, sticky="w", padx=6)
            color = T.SUCCESS if m.improved else (T.MUTED if m.change_text == "no change" else T.WARN)
            self._bar(grid, m.after / top, m.after_text, color).grid(row=row, column=2, sticky="w", padx=6)
            label(grid, m.change_text, (T.FONT, 10, "bold"), color, bg).grid(row=row, column=3, sticky="w", padx=6)
        for note in report.notes:
            label(self.inner, "• " + note, T.F_SMALL, T.MUTED, bg).pack(fill="x", pady=(4, 0))

    def _bar(self, parent, frac: float, text: str, color: str) -> tk.Canvas:
        w, h = self.BAR_W, 22
        c = tk.Canvas(parent, width=w, height=h, bg=self._bg, highlightthickness=0)
        c.create_rectangle(0, 6, w - 90, h - 6, fill=T.SIDEBAR, outline="")
        if frac > 0:
            c.create_rectangle(0, 6, max(3, (w - 90) * min(frac, 1)), h - 6, fill=color, outline="")
        c.create_text(w - 84, h / 2, text=text, anchor="w", fill=T.TEXT, font=(T.FONT, 9, "bold"))
        return c
