#!/usr/bin/env python3
"""
script/rootkit_sim.py -- simulated rootkit process-hiding tool, for demoing K-Guard's CLC check.

Genuinely hiding a PID from EVERY /proc reader on a real system needs either a kernel module or a
system-wide LD_PRELOAD hook -- both too invasive/risky to install on a demo machine two days before
a presentation (a bad LD_PRELOAD hook can break every program on the box, including your shell).

So instead, this writes the PID to output/rootkit_sim_hidden.json, and clc_daemon.py's
get_proc_pids() subtracts it from its real /proc scan -- the same SET DIFFERENCE a real hide would
produce. The two programs only talk through that file: run this in one terminal and
`sudo python3 src/user/clc_daemon.py` in another, with no special flags, same as a real detector
running against a real (separately running) rootkit.

Usage:
    python3 script/rootkit_sim.py --spawn                # starts `sleep 300`, hides it, prints its PID
    python3 script/rootkit_sim.py --hide <PID>            # hides an already-running process
    python3 script/rootkit_sim.py --unhide <PID>
    python3 script/rootkit_sim.py --list
    python3 script/rootkit_sim.py --clear                 # unhide everything
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "user"))
from clc_alerts import OUTPUT_DIR, read_hidden_pids, write_hidden_pids  # noqa: E402

SIM_FILE = OUTPUT_DIR / "rootkit_sim_hidden.json"


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, just owned by someone else
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--spawn", action="store_true", help="start `sleep`, hide it, print its PID")
    g.add_argument("--hide", type=int, metavar="PID", help="hide an already-running process")
    g.add_argument("--unhide", type=int, metavar="PID", help="unhide a process")
    g.add_argument("--list", action="store_true", help="show currently simulated-hidden PID(s)")
    g.add_argument("--clear", action="store_true", help="unhide everything")
    ap.add_argument("--seconds", type=int, default=300, help="lifetime for --spawn (default: 300)")
    args = ap.parse_args()

    hidden = read_hidden_pids(SIM_FILE)

    if args.list:
        print(f"Currently simulated-hidden PID(s): {sorted(hidden) or 'none'}")
    elif args.clear:
        write_hidden_pids(set(), SIM_FILE)
        print("Cleared. Nothing is simulated-hidden anymore.")
    elif args.spawn:
        proc = subprocess.Popen(["sleep", str(args.seconds)])
        hidden.add(proc.pid)
        write_hidden_pids(hidden, SIM_FILE)
        print(f"[rootkit_sim] spawned PID {proc.pid} (sleep {args.seconds}s) and marked it hidden.")
        print("It will disappear from clc_daemon.py's /proc view on its next scan (every ~2.5s).")
    elif args.hide is not None:
        if not _alive(args.hide):
            print(f"Warning: PID {args.hide} doesn't look alive right now -- hiding it anyway.")
        hidden.add(args.hide)
        write_hidden_pids(hidden, SIM_FILE)
        print(f"PID {args.hide} marked hidden.")
    elif args.unhide is not None:
        hidden.discard(args.unhide)
        write_hidden_pids(hidden, SIM_FILE)
        print(f"PID {args.unhide} unhidden.")


if __name__ == "__main__":
    main()
