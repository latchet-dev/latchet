#!/usr/bin/env python3
"""Schedule lab/run-all.sh -j N. Refresh estimates with parallel.py --update lab.json."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from contextlib import ExitStack

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent
TABLE = LAB / "durations.json"
# The customer example uses a fixed subnet. The upgrade tests
# share a downloaded old release and installer fixtures.
GROUPS = [
    {"router", "dns-split", "tun-dns", "packet-abi"},
    {"state-rc1", "get-upgrade", "get-script", "reinstall"},
]


def estimates(path):
    return {r["scenario"]: r["duration_ms"] for r in json.loads(path.read_text()) if r["ok"]}


def exclusive(name):
    with (LAB / "scenarios" / (name + ".sh")).open() as source:
        for line in source:
            if line.strip() == "# lab: exclusive":
                return True
            if line.strip() and not line.startswith("#"):
                break
    return False


def run(slot, phase, names, row=None):
    env = dict(os.environ, LAB_SLOT=str(slot), LAB_LOCK_HELD="1", LAB_PARALLEL="1",
               LAB_PHASE=phase, LAB_ROW=str(row),
               COMPOSE_PARALLEL_LIMIT="4")
    cmd = [LAB / "run-all.sh", "--exact", *names]
    if phase in {"preflight", "down"}:
        cmd = [LAB / f"{phase}.sh"]
    result = subprocess.run(cmd, env=env, cwd=ROOT, stdin=subprocess.DEVNULL)
    if phase != "scenario" or not row.exists():
        result.check_returncode()
    return result.returncode


def schedule(pool, slots, names, tmp):
    pending = names.copy()
    active = {}
    failed = False
    while pending or active:
        for slot in slots:
            if slot in active.values():
                continue
            busy = {name for name, _ in active}
            blocked = set().union(*(group for group in GROUPS if group & busy))
            name = next((n for n in pending if n not in blocked), None)
            if name is None:
                break
            pending.remove(name)
            print(f"slot {slot}: {name}", flush=True)
            task = pool.submit(run, slot, "scenario", [name], tmp / name)
            active[name, task] = slot
        done, _ = wait([t for _, t in active], return_when=FIRST_COMPLETED)
        for name, task in list(active):
            if task in done:
                slot = active.pop((name, task))
                failed |= task.result() != 0
                logs = f"fail-logs/{name}"
                dest = work(slots[0]) / logs
                if slot != slots[0]:
                    if dest.exists():
                        shutil.rmtree(dest)
                    src = work(slot) / logs
                    if src.exists():
                        shutil.copytree(src, dest)
    return failed


def work(slot):
    return ROOT / "target" / f"lab-work-{slot}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-j", type=int)
    parser.add_argument("--update", type=Path)
    parser.add_argument("--exact", action="store_true")
    parser.add_argument("names", nargs="*")
    args = parser.parse_args()
    durations = json.loads(TABLE.read_text())
    if args.update:
        durations.update(estimates(args.update))
        TABLE.write_text(json.dumps(durations, sort_keys=True, indent=2) + "\n")
        return 0
    first = int(os.getenv("LAB_SLOT", "1"))
    if not args.j or args.j < 1 or first < 1 or first + args.j > 56:
        parser.error("choose consecutive slots within 1..55")
    if any(k in os.environ for k in ("LAB_WORK_DIR", "LAB_WORK_SUBDIR", "LAB_LOCK",
                                     "LATCHET_LAB_PROJECT", "LAB_SUBNET_PREFIX",
                                     "LAB_SUBNET6_PREFIX", "LAB_LOCK_HELD", "LAB_SECRETS_DIR")):
        parser.error("use LAB_SLOT alone to select the first parallel slot")
    all_names = {p.stem for p in (LAB / "scenarios").glob("*.sh")}
    if args.exact:
        names = set(args.names)
        if names - all_names:
            parser.error(f"unknown scenarios: {sorted(names - all_names)}")
    else:
        if len(args.names) > 1:
            parser.error("use --exact for a list of names")
        pattern = args.names[0] if args.names else ""
        names = {n for n in all_names if pattern in n and
                 (n not in {"nat-matrix", "roam-matrix"} or n == pattern)}
    if not names:
        print("No matching scenarios")
        return 0
    output = work(first) / "lab.json"
    with ExitStack() as stack:
        slots = range(first, first + min(args.j, len(names)))
        # A second runner in this checkout could overwrite mounted executables.
        output.parent.mkdir(parents=True, exist_ok=True)
        build_lock = stack.enter_context((ROOT / "target/.lab-run.lock").open("a"))
        fcntl.flock(build_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for slot in slots:
            lock = stack.enter_context(open(f"/tmp/latchet-lab-{slot}.lock", "a"))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.getenv("LATCHET_SKIP_PREFLIGHT") != "1":
                run(slot, "preflight", [])
        if output.exists():
            durations.update(estimates(output))
        ordered = sorted(names, key=lambda n: (-durations.get(n, float("inf")), n))
        solo = [n for n in ordered if exclusive(n)]
        shared = [n for n in ordered if n not in solo]
        slots = slots[:max(1, len(shared))]
        started = time.monotonic()
        run(first, "build", ordered)
        print(f"Build finished in {time.monotonic() - started:.1f}s", flush=True)
        started = time.monotonic()
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        # Each topology starts dozens of systemd scopes on the host.
        with ThreadPoolExecutor(min(2, len(slots))) as pool:
            starts = [pool.submit(run, s, "start", []) for s in slots]
            for task in starts:
                task.result()
        with ThreadPoolExecutor(len(slots)) as pool:
            failed = schedule(pool, slots, shared, tmp)
            if solo:
                # A finished scenario can leave a running server. Release
                # idle topologies before measuring CPU, RSS and packet timing.
                for slot in slots[1:]:
                    run(slot, "down", [])
            print(f"Parallel phase finished in {time.monotonic() - started:.1f}s", flush=True)
            started = time.monotonic()
            failed |= schedule(pool, slots[:1], solo, tmp)
            print(f"Exclusive phase finished in {time.monotonic() - started:.1f}s", flush=True)
        rows = tmp / "rows.tsv"
        rows.write_bytes(b"".join((tmp / n).read_bytes() for n in sorted(names)))
        result = subprocess.run([sys.executable, LAB / "lib/summarize.py", rows, output])
        return int(failed or result.returncode != 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BlockingIOError:
        sys.exit("Lab checkout or slot already in use")
    except subprocess.CalledProcessError as error:
        sys.exit(f"{error.cmd[0]} exited with status {error.returncode}")
