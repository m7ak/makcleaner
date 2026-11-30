"""Tiny headless stand-in for tkinter so the GUI code can be smoke-tested in CI without a display.

It only checks that the UI code is wired correctly (names, arguments, call flow); it draws nothing.
"""
import itertools
import sys
import types


class _Any:
    def __init__(self, *a, **k):
        pass

    def __call__(self, *a, **k):
        return _Any()

    def __getattr__(self, name):
        return _Any()

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return True


class Var:
    def __init__(self, master=None, value=None):
        self._v = value

    def get(self):
        return self._v

    def set(self, v):
        self._v = v


class Widget:
    def __init__(self, master=None, *a, **kw):
        self.master = master
        self._cfg = dict(kw)
        self._after = []

    def configure(self, **kw):
        self._cfg.update(kw)

    config = configure

    def cget(self, k):
        return self._cfg.get(k, "")

    def after(self, ms, fn=None, *a):
        self._after.append(fn)
        return f"after{len(self._after)}"

    def winfo_ismapped(self):
        return False

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _Any()


class Tk(Widget):
    pass


class TclError(Exception):
    pass


_ids = itertools.count()


class Treeview(Widget):
    def __init__(self, master=None, columns=(), **kw):
        super().__init__(master, **kw)
        self.columns = list(columns)
        self.rows = {}
        self.order = []
        self._sel = []

    def insert(self, parent, index, values=(), tags=()):
        iid = f"I{next(_ids)}"
        self.rows[iid] = dict(zip(self.columns, values))
        self.order.append(iid)
        return iid

    def delete(self, *iids):
        for i in iids:
            self.rows.pop(i, None)
            if i in self.order:
                self.order.remove(i)

    def get_children(self, item=""):
        return tuple(self.order)

    def set(self, iid, col=None, value=None):
        if value is None:
            return self.rows[iid].get(col, "")
        self.rows[iid][col] = value

    def selection(self):
        return tuple(self._sel)

    def selection_add(self, iid):
        self._sel.append(iid)

    def move(self, iid, parent, idx):
        self.order.remove(iid)
        self.order.insert(idx, iid)


def install():
    tk = types.ModuleType("tkinter")
    tk._FAKE = True
    for name in ("Frame", "Label", "Canvas", "Text", "Entry", "Checkbutton", "Button"):
        setattr(tk, name, type(name, (Widget,), {}))
    tk.Tk = Tk
    tk.TclError = TclError
    tk.StringVar = tk.BooleanVar = tk.IntVar = Var
    ttk = types.ModuleType("tkinter.ttk")
    for name in ("Progressbar", "Scrollbar", "Combobox", "Checkbutton"):
        setattr(ttk, name, type(name, (Widget,), {}))
    ttk.Style = _Any
    ttk.Treeview = Treeview
    mb = types.ModuleType("tkinter.messagebox")
    mb.askyesno = lambda *a, **k: True
    mb.showinfo = mb.showerror = mb.showwarning = lambda *a, **k: None
    fd = types.ModuleType("tkinter.filedialog")
    fd.askdirectory = lambda *a, **k: ""
    tk.ttk, tk.messagebox, tk.filedialog = ttk, mb, fd
    sys.modules.update({"tkinter": tk, "tkinter.ttk": ttk, "tkinter.messagebox": mb, "tkinter.filedialog": fd})
