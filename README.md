<p align="center"><img src="assets/banner.png" alt="MakCleaner – clean it, speed it up, keep it safe"></p>

<h1 align="center">MakCleaner</h1>
<p align="center"><b>Free, open-source PC cleaner, RAM booster and antivirus for Windows 10 / 11.</b><br>
No ads, no “PRO version”, no telemetry. All the code is right here.</p>

<p align="center">
  <a href="../../releases/latest"><b>⬇ Download MakCleaner.exe</b></a> ·
  <a href="#features">Features</a> ·
  <a href="#before--after-results">Before / After</a> ·
  <a href="#faq">FAQ</a>
</p>

---

## Features

| Module | What it does |
|---|---|
| **Smart Scan** | One click finds junk files, viruses and wasted RAM. Review the results, then hit **Fix everything**. |
| **Junk Cleaner** | %TEMP%, Windows\Temp, Windows Update cache, Delivery Optimization, crash dumps, error reports, logs, thumbnail cache, DirectX / NVIDIA / AMD shader cache, Chrome / Edge / Brave / Vivaldi / Firefox / Opera cache (every profile), Discord, Spotify, Teams, Steam, Recycle Bin, DNS cache. Passwords, history and cookies are never touched. |
| **RAM Booster** | Trims memory that every running program holds on to (`EmptyWorkingSet`) and, as administrator, clears the standby cache – the same technique as RAMMap / ISLC. Nothing gets closed. Also shows which programs use the most memory. |
| **Antivirus** | **Microsoft Defender** (full engine, updated daily by Microsoft): status, definition updates, quick / full / folder scans, threat removal. **Plus the MakCleaner scanner**: an extendable malware hash list, EICAR detection and heuristics for classic tricks – double extensions (`invoice.pdf.exe`), right-to-left name spoofing, scripts in Startup, hidden programs in Temp, `autorun.inf` on USB sticks. |
| **Quarantine** | Dangerous files are moved out and scrambled so they can't run. Restore one if it was a false alarm, or delete it for good. |
| **Disk Analyzer** | Scans every file: the biggest ones, **duplicates** (verified by content hash, not just name), empty folders and old downloads. Deleting goes to the **Recycle Bin**, so it can be undone. |
| **Startup Manager** | See what launches with Windows and switch it off. Everything can be re-enabled later – nothing is lost. |
| **Results History** | Every action is saved with its before / after numbers. |
| **Safety first** | Windows restore point before cleaning, files in use are skipped (never forced), system folders are protected, everything goes to the activity log. |

## Before / After results

Every cleanup, RAM boost, virus removal and startup change ends with a results card, so you can **see** what MakCleaner did:

| Metric | Before | After | Change |
|---|---|---|---|
| Junk files | 6.4 GB | 38 MB | −6.4 GB (99%) |
| Free space on C: | 41.2 GB | 47.6 GB | +6.4 GB (16%) |
| RAM in use | 11.8 GB | 7.8 GB | −4.0 GB (34%) |
| Active threats | 3 | 0 | −3 |

<sub>Example numbers – yours depend on your PC.</sub>

The “after” numbers are measured again after the action (the junk folders are rescanned, the disk and RAM are re-read), not estimated. All past results are listed on the **Results History** page.

## Install

1. Download **`MakCleaner.exe`** from [Releases](../../releases/latest).
2. Right-click → **Run as administrator** for the full cleanup (or use the “Restart as administrator” button inside the app).

> Windows SmartScreen may warn you the first time because the exe isn't code-signed (signing certificates cost money). Click **More info → Run anyway**. The exe is built automatically by GitHub Actions from the code in this repository, so you can check exactly what's in it.

**From source:** install [Python 3.10+](https://www.python.org/downloads/) and run

```bat
python -m makcleaner
```

No third-party packages are needed – only the Python standard library.

## Command line (scheduled cleanup)

```bat
MakCleaner.exe --clean      :: clean junk files
MakCleaner.exe --ram        :: boost RAM
MakCleaner.exe --virus      :: quick virus scan + quarantine confirmed threats
MakCleaner.exe --all        :: all of the above
```

Put `--all` in **Task Scheduler** to run it weekly.

## FAQ

**Is the antivirus as good as a paid one?**
A good antivirus needs millions of signatures updated every day plus behaviour monitoring. That's why MakCleaner doesn't reinvent the wheel: it drives Microsoft Defender – already built into Windows and consistently top-rated by AV-TEST – and adds a fast scanner of its own on top for tricks malware commonly uses. Files that are only *suspicious* are never deleted automatically; you decide.

**Can I add my own malware signatures?**
Yes: add lines like `sha256 ThreatName` to `%LOCALAPPDATA%\MakCleaner\signatures.txt` (Settings → Custom signatures).

**Where does MakCleaner keep its data?**
Settings, the activity log, results history and quarantine live in `%LOCALAPPDATA%\MakCleaner`.

**Why does RAM go back up after a while?**
That's normal – programs page back in the memory they actually use. The boost removes what they were holding *without* using it.

## Build the exe yourself

```bat
build_exe.bat
```

Every push to `main` runs the tests on Windows and Linux, builds `MakCleaner.exe` and publishes it as a release.

## Project layout

```
makcleaner/
  core/          logic (no UI, fully tested)
    junk.py         junk categories, scanning, cleaning
    memory.py       RAM, CPU, disks, processes, RAM booster (Win32 API)
    antivirus.py    MakCleaner scanner + Microsoft Defender integration
    quarantine.py   encrypted quarantine, restore
    report.py       before / after measurements and results history
    files.py        large files, duplicates, empty folders
    startup.py      startup programs (registry + Startup folder)
    system.py       restore point, settings, activity log
  ui/            interface (tkinter, dark theme)
tests/           automated tests, including a headless test of the whole UI
assets/          icon, banner (banner.html is the source of banner.png)
```

## Contributing

Pull requests are welcome: new cleanup categories, signatures, translations, design.

```bash
pip install pytest
python -m pytest
```

## License

[MIT](LICENSE) – use, modify and share freely.
