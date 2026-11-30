"""Colours, fonts and ttk styling for the dark MakCleaner look."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

BG = "#0e1117"
SIDEBAR = "#131722"
CARD = "#1a1f2b"
CARD_HOVER = "#212736"
BORDER = "#262c3b"
ACCENT = "#4f8cff"
ACCENT_HOVER = "#6a9fff"
SUCCESS = "#2fd07f"
WARN = "#f5a524"
DANGER = "#ff5c6c"
TEXT = "#e8ebf2"
MUTED = "#8b92a6"
SELECT = "#26324d"

FONT = "Segoe UI"
F_TITLE = (FONT, 20, "bold")
F_H2 = (FONT, 13, "bold")
F_BODY = (FONT, 10)
F_SMALL = (FONT, 9)
F_BIG = (FONT, 26, "bold")
F_NAV = (FONT, 11)


def apply(root: tk.Tk) -> None:
    root.configure(bg=BG)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=BG, foreground=TEXT, font=F_BODY, borderwidth=0)
    style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                    rowheight=30, borderwidth=0, font=F_BODY)
    style.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", TEXT)])
    style.configure("Treeview.Heading", background=SIDEBAR, foreground=MUTED, relief="flat",
                    font=(FONT, 9, "bold"), padding=(8, 6))
    style.map("Treeview.Heading", background=[("active", CARD_HOVER)])
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    for name, color in (("Accent", ACCENT), ("Success", SUCCESS), ("Danger", DANGER)):
        style.configure(f"{name}.Horizontal.TProgressbar", troughcolor=SIDEBAR, background=color,
                        bordercolor=SIDEBAR, lightcolor=color, darkcolor=color, thickness=8)
    style.configure("Vertical.TScrollbar", background=CARD, troughcolor=BG, bordercolor=BG,
                    arrowcolor=MUTED, lightcolor=CARD, darkcolor=CARD, gripcount=0)
    style.map("Vertical.TScrollbar", background=[("active", CARD_HOVER)])
    style.configure("TCheckbutton", background=CARD, foreground=TEXT, font=F_BODY)
    style.map("TCheckbutton", background=[("active", CARD)], indicatorcolor=[("selected", ACCENT), ("!selected", SIDEBAR)])
    style.configure("TCombobox", fieldbackground=SIDEBAR, background=SIDEBAR, foreground=TEXT,
                    arrowcolor=TEXT, bordercolor=BORDER)
    root.option_add("*TCombobox*Listbox.background", SIDEBAR)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
