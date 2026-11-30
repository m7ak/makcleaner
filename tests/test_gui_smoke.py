"""Headless smoke test of the whole UI: builds every page and runs the main flows end to end."""
import sys
import time

import pytest


@pytest.fixture()
def app(tmp_path, monkeypatch):
    # Always use the headless stub (even where real Tk exists) and restore sys.modules afterwards.
    from tests import fake_tk
    for name in ("tkinter", "tkinter.ttk", "tkinter.messagebox", "tkinter.filedialog"):
        monkeypatch.setitem(sys.modules, name, None)
    fake_tk.install()
    for k in [m for m in sys.modules if m.startswith("makcleaner")]:
        monkeypatch.delitem(sys.modules, k)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("TEMP", str(tmp_path / "temp"))
    monkeypatch.setenv("TMP", str(tmp_path / "temp"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "temp").mkdir()
    # Keep the test sandboxed: only the (redirected) user Temp folder, no Defender, no restore point.
    from makcleaner.core import antivirus, junk
    real_build = junk.build_categories
    monkeypatch.setattr(junk, "build_categories", lambda: [c for c in real_build() if c.key == "user_temp"])
    monkeypatch.setattr(antivirus, "quick_scan_paths", lambda: [tmp_path / "temp"])
    monkeypatch.setattr(antivirus, "defender_status", lambda: {"available": False, "reason": "test"})
    monkeypatch.setattr(antivirus, "defender_threats", lambda: [])
    monkeypatch.setattr(antivirus, "defender_scan", lambda *a, **k: (0, ""))
    from makcleaner.app import App
    a = App()
    a.settings["restore_point_before_clean"] = False
    yield a


def drain(app, timeout=20):
    """Process queued UI callbacks until worker threads are done."""
    import queue
    import threading
    end = time.time() + timeout
    while time.time() < end:
        try:
            cb, args = app._q.get(timeout=0.2)
            cb(*args)
        except queue.Empty:
            if threading.active_count() == 1:
                return


def test_all_pages_show(app):
    for key in app.pages:
        app.show(key)
        drain(app)


def test_junk_scan_and_clean(app, tmp_path):
    import os
    f = tmp_path / "temp" / "junk.tmp"
    f.write_bytes(b"x" * 5000)
    os.utime(f, (time.time() - 7200, time.time() - 7200))
    page = app.pages["junk"]
    page.scan()
    drain(app)
    names = [c.name for c in page.tree.checked()]
    assert any("Temporary" in n for n in names)
    page.clean()
    drain(app)
    assert not f.exists()
    rep = app.reports.all()[0]
    assert rep.action == "Junk cleanup"
    junk_metric = rep.metrics[0]
    assert junk_metric.before >= 5000 and junk_metric.after == 0 and junk_metric.improved
    assert app.log.total_freed() >= 5000


def test_smart_scan_and_fix(app, tmp_path):
    from makcleaner.core.antivirus import EICAR
    bad = tmp_path / "temp" / "eicar.com"
    bad.write_bytes(EICAR)
    dash = app.pages["dashboard"]
    dash._smart_scan()
    drain(app, 60)
    assert dash._result is not None
    av = app.pages["antivirus"]
    assert any(d.name == "EICAR-Test-File" for d in av.tree.checked())
    dash._fix_all()
    drain(app, 60)
    assert not bad.exists()
    assert len(app.quarantine.items()) == 1
    rep = app.reports.all()[0]
    assert rep.action == "Fix everything"
    threats = next(m for m in rep.metrics if m.label == "Active threats")
    assert (threats.before, threats.after) == (1, 0)
    app.show("history")
    assert app.pages["history"].tree.payload
    app.show("quarantine")
    assert len(app.pages["quarantine"].tree.payload) == 1


def test_files_duplicates(app, tmp_path):
    import os
    d = tmp_path / "data"
    d.mkdir()
    blob = os.urandom(2 * 1024 * 1024)
    (d / "a.bin").write_bytes(blob)
    (d / "b.bin").write_bytes(blob)
    page = app.pages["files"]
    page.set_mode("dupes")
    page.root_var.set(str(d))
    page.scan()
    drain(app)
    assert len(page.tree.checked()) == 1  # second copy pre-selected, original kept


def test_ram_page(app):
    page = app.pages["ram"]
    app.show("ram")
    drain(app)
    assert page.tree.payload
    page.optimize()
    drain(app)
    assert "Freed" in page.result.cget("text")
    assert app.reports.all()[0].action == "RAM boost"


def test_antivirus_page_scan_and_quarantine(app, tmp_path):
    from makcleaner.core.antivirus import EICAR
    (tmp_path / "temp" / "x.com").write_bytes(EICAR)
    (tmp_path / "temp" / "factura.pdf.exe").write_bytes(b"MZ")
    page = app.pages["antivirus"]
    app.show("antivirus")
    page.scan("quick")
    drain(app, 60)
    names = {d.name for d in page.tree.payload.values()}
    assert {"EICAR-Test-File", "Heur.DoubleExtension"} <= names
    assert [d.name for d in page.tree.checked()] == ["EICAR-Test-File"]  # suspicious not auto-selected
    page.quarantine_sel()
    rep = app.reports.all()[0]
    assert rep.action == "Threats quarantined" and (rep.metrics[0].before, rep.metrics[0].after) == (1, 0)
    assert not (tmp_path / "temp" / "x.com").exists()
    assert (tmp_path / "temp" / "factura.pdf.exe").exists()


def test_files_large(app, tmp_path):
    d = tmp_path / "big"
    d.mkdir()
    (d / "movie.mkv").write_bytes(b"\0" * 3 * 1024 * 1024)
    page = app.pages["files"]
    page.set_mode("large")
    page.root_var.set(str(d))
    page.min_var.set("1")
    page.scan()
    drain(app)
    assert len(page.tree.payload) == 1
