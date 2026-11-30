"""Entry point.

    python -m makcleaner              -> opens the app
    python -m makcleaner --clean      -> cleans junk (default categories) without a window
    python -m makcleaner --ram        -> optimizes RAM
    python -m makcleaner --virus      -> quick virus scan (MakCleaner + Defender), quarantines confirmed threats
    python -m makcleaner --all        -> all three (handy for Windows Task Scheduler)
"""
from __future__ import annotations

import argparse
import sys


def _cli(args) -> int:
    from .core import antivirus, junk, memory
    from .core.quarantine import Quarantine
    from .core.system import ActivityLog
    from .core.utils import format_bytes

    log = ActivityLog()
    if args.clean or args.all:
        cats = junk.scan([c for c in junk.build_categories() if c.default_on])
        r = junk.clean(cats)
        print(f"Cleanup: freed {format_bytes(r['freed'])} ({r['deleted']} items, {r['skipped']} in use)")
        log.write(f"CLI cleanup: FREED {r['freed']} bytes")
    if args.ram or args.all:
        r = memory.optimize_ram()
        print(f"RAM: freed {format_bytes(r['freed'])} from {r['processes']} processes")
        log.write(f"CLI RAM: +{r['freed']}")
    if args.virus or args.all:
        det = antivirus.scan(antivirus.quick_scan_paths())
        q = Quarantine()
        for d in det:
            if d.severity == "threat":
                q.add(__import__("pathlib").Path(d.path), d.name)
                print(f"[QUARANTINED] {d.name}: {d.path}")
            else:
                print(f"[SUSPICIOUS] {d.name}: {d.path}")
        code, _ = antivirus.defender_scan("quick")
        print("Defender: " + ("threats found and handled" if code == 2 else "ok" if code == 0 else f"code {code}"))
        log.write(f"CLI antivirus: {len(det)} detections, Defender code {code}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="makcleaner", description="MakCleaner – PC cleaner + antivirus")
    p.add_argument("--clean", action="store_true", help="clean junk files")
    p.add_argument("--ram", action="store_true", help="optimize RAM")
    p.add_argument("--virus", action="store_true", help="quick virus scan")
    p.add_argument("--all", action="store_true", help="all of the above")
    args = p.parse_args()
    if args.clean or args.ram or args.virus or args.all:
        return _cli(args)
    from .app import main as gui
    gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
