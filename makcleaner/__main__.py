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
        print(f"Curățare: eliberat {format_bytes(r['freed'])} ({r['deleted']} elemente, {r['skipped']} în uz)")
        log.write(f"CLI curățare: FREED {r['freed']} bytes")
    if args.ram or args.all:
        r = memory.optimize_ram()
        print(f"RAM: eliberat {format_bytes(r['freed'])} din {r['processes']} procese")
        log.write(f"CLI RAM: +{r['freed']}")
    if args.virus or args.all:
        det = antivirus.scan(antivirus.quick_scan_paths())
        q = Quarantine()
        for d in det:
            if d.severity == "threat":
                q.add(__import__("pathlib").Path(d.path), d.name)
                print(f"[CARANTINĂ] {d.name}: {d.path}")
            else:
                print(f"[SUSPECT]   {d.name}: {d.path}")
        code, _ = antivirus.defender_scan("quick")
        print("Defender: " + ("amenințări găsite și tratate" if code == 2 else "ok" if code == 0 else f"cod {code}"))
        log.write(f"CLI antivirus: {len(det)} detecții, Defender cod {code}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="makcleaner", description="MakCleaner – PC cleaner + antivirus")
    p.add_argument("--clean", action="store_true", help="curăță fișierele inutile")
    p.add_argument("--ram", action="store_true", help="optimizează RAM")
    p.add_argument("--virus", action="store_true", help="scanare rapidă de viruși")
    p.add_argument("--all", action="store_true", help="toate cele de mai sus")
    args = p.parse_args()
    if args.clean or args.ram or args.virus or args.all:
        return _cli(args)
    from .app import main as gui
    gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
