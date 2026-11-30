import os
import time
from pathlib import Path


from makcleaner.core import antivirus, files, junk, memory, utils
from makcleaner.core.quarantine import Quarantine
from makcleaner.core.system import ActivityLog, Settings

EICAR = antivirus.EICAR


def test_format_bytes():
    assert utils.format_bytes(0) == "0 B"
    assert utils.format_bytes(1536) == "1.5 KB"
    assert utils.format_bytes(5 * 1024 ** 3) == "5.0 GB"


def test_protected_paths():
    assert utils.is_protected(Path("/"))
    assert not utils.is_protected(Path("/tmp/some/junk"))


def test_clear_folder_contents_keeps_folder_and_fresh_files(tmp_path):
    old = tmp_path / "old.tmp"
    old.write_bytes(b"x" * 100)
    os.utime(old, (time.time() - 7200, time.time() - 7200))
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.tmp").write_bytes(b"y" * 50)
    os.utime(tmp_path / "sub", (time.time() - 7200, time.time() - 7200))
    fresh = tmp_path / "fresh.tmp"
    fresh.write_bytes(b"z")
    freed, deleted, skipped = utils.clear_folder_contents(tmp_path, min_age_seconds=3600)
    assert tmp_path.is_dir()
    assert not old.exists() and not (tmp_path / "sub").exists()
    assert fresh.exists()
    assert freed == 150 and deleted == 2 and skipped == 1


def test_junk_scan_and_clean(tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}.tmp").write_bytes(b"a" * 1000)
    cat = junk.JunkCategory("t", "Test", "", "Sistem", paths=[tmp_path, tmp_path / "missing"])
    found = junk.scan([cat])
    assert found == [cat] and cat.size == 3000 and cat.count == 3
    assert cat.paths == [tmp_path]
    res = junk.clean(found)
    assert res["freed"] == 3000 and res["deleted"] == 3
    assert list(tmp_path.iterdir()) == []


def test_build_categories_has_core_entries():
    keys = {c.key for c in junk.build_categories()}
    assert {"user_temp", "win_temp", "recycle_bin", "update_cache"} <= keys


def test_memory_and_cpu():
    st = memory.memory_status()
    assert st.total > 0 and 0 <= st.percent <= 100
    cpu = memory.CpuMeter()
    time.sleep(0.05)
    assert 0 <= cpu.percent() <= 100
    assert memory.drives()
    assert memory.list_processes()


def test_eicar_detected(tmp_path):
    f = tmp_path / "eicar.com"
    f.write_bytes(EICAR)
    det = antivirus.scan([tmp_path], signatures={})
    assert len(det) == 1 and det[0].severity == "threat" and det[0].name == "EICAR-Test-File"


def test_hash_signature_and_heuristics(tmp_path):
    bad = tmp_path / "tool.exe"
    bad.write_bytes(b"MZ evil payload")
    import hashlib
    sigs = {hashlib.sha256(b"MZ evil payload").hexdigest(): "Trojan.Test"}
    (tmp_path / "factura.pdf.exe").write_bytes(b"MZ other")
    (tmp_path / ("poza‮gpj.exe")).write_bytes(b"MZ other2")
    (tmp_path / "normal.pdf").write_bytes(b"%PDF")
    (tmp_path / "setup.exe").write_bytes(b"MZ clean")
    det = {Path(d.path).name: d for d in antivirus.scan([tmp_path], signatures=sigs)}
    assert det["tool.exe"].name == "Trojan.Test" and det["tool.exe"].severity == "threat"
    assert det["factura.pdf.exe"].name == "Heur.DoubleExtension"
    assert det["poza‮gpj.exe"].name == "Heur.RTLO-Spoof"
    assert "normal.pdf" not in det and "setup.exe" not in det


def test_bundled_signatures_load():
    sigs = antivirus.load_signatures()
    assert sigs["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] == "EICAR-Test-File"


def test_quarantine_roundtrip(tmp_path):
    q = Quarantine(tmp_path / "q")
    f = tmp_path / "virus.exe"
    f.write_bytes(EICAR)
    item = q.add(f, "EICAR")
    assert not f.exists()
    stored = (tmp_path / "q" / f"{item.id}.qbin").read_bytes()
    assert EICAR not in stored  # scrambled, can't run / won't re-trigger
    assert [i.id for i in q.items()] == [item.id]
    restored = q.restore(item.id)
    assert restored.read_bytes() == EICAR and q.items() == []
    item2 = q.add(restored, "again")
    q.delete(item2.id)
    assert q.items() == [] and not list((tmp_path / "q").glob("*.qbin"))


def test_duplicates_and_large(tmp_path):
    data = os.urandom(300_000)
    (tmp_path / "a.bin").write_bytes(data)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.bin").write_bytes(data)
    (tmp_path / "c.bin").write_bytes(data[:-1] + b"\x00" if data[-1] else data[:-1] + b"\x01")
    groups = files.find_duplicates([tmp_path], min_size=1000)
    assert len(groups) == 1
    assert {Path(f.path).name for f in groups[0]} == {"a.bin", "b.bin"}
    large = files.find_large_files([tmp_path], min_size=200_000)
    assert len(large) == 3


def test_empty_folders(tmp_path):
    (tmp_path / "e1" / "e2").mkdir(parents=True)
    (tmp_path / "full").mkdir()
    (tmp_path / "full" / "x").write_text("x")
    empty = files.find_empty_folders([tmp_path])
    assert str(tmp_path / "e1" / "e2") in empty and str(tmp_path / "full") not in empty


def test_settings_and_log(tmp_path):
    s = Settings(tmp_path / "s.json")
    s["large_file_min_mb"] = 123
    assert Settings(tmp_path / "s.json")["large_file_min_mb"] == 123
    log = ActivityLog(tmp_path / "a.log")
    log.write("Junk FREED 1000 bytes")
    log.write("Junk FREED 24 bytes")
    assert log.total_freed() == 1024


def test_skip_only_applies_below_chosen_root():
    assert files._skip("C:\\Users\\a\\AppData\\Local\\x.bin", "C:\\Users\\a")
    assert not files._skip("C:\\Users\\a\\AppData\\Local\\Temp\\x.bin", "C:\\Users\\a\\AppData\\Local\\Temp")


def test_defender_history_is_merged(monkeypatch):
    rows = [{"ThreatID": 1, "Name": "Trojan:Win32/Bitrep.B", "ActionSuccess": True,
             "Resources": ["file:_F:\\autorun.inf|open", "file:_F:\\autorun.inf", "file:_F:\\Game.EXE"]}] * 9
    rows += [{"ThreatID": 1, "Name": "Trojan:Win32/Bitrep.B", "ActionSuccess": True,
              "Resources": "file:_C:\\Desktop\\Game.exe"},
             {"ThreatID": 2, "Name": "Trojan:X", "ActionSuccess": False, "Resources": ["file:_C:\\bad.exe"]}]
    monkeypatch.setattr(antivirus, "IS_WINDOWS", True)
    monkeypatch.setattr(antivirus, "_ps_json", lambda *a, **k: rows)
    det = antivirus.defender_threats()
    assert len(det) == 3
    usb = next(d for d in det if d.path.startswith("F:"))
    assert usb.path == "F:\\autorun.inf, F:\\Game.EXE" and usb.severity == "resolved" and "9 times" in usb.detail
    assert next(d for d in det if d.name == "Trojan:X").severity == "threat"


def test_report_metrics_and_store(tmp_path):
    from makcleaner.core.report import Metric, Report, ReportStore
    junk_m = Metric("Junk files", 2 * 1024 ** 3, 100 * 1024 ** 2)
    assert junk_m.improved and junk_m.before_text == "2.0 GB" and junk_m.change_text.startswith("−1.9 GB")
    free = Metric("Free space", 10, 20, unit="count", lower_is_better=False)
    assert free.improved and free.change_text == "+10 (100%)"
    assert Metric("x", 5, 5, unit="count").change_text == "no change"
    store = ReportStore(tmp_path / "r.json")
    store.add(Report("Junk cleanup", [junk_m]))
    store.add(Report("Threats quarantined", [Metric("Active threats", 3, 0, unit="count")]))
    items = store.all()
    assert [r.action for r in items] == ["Threats quarantined", "Junk cleanup"]
    assert items[1].headline == "Junk files: 2.0 GB → 100.0 MB"
    t = store.totals()
    assert t["threats"] == 3 and t["freed"] == 2 * 1024 ** 3 - 100 * 1024 ** 2 and t["runs"] == 2
