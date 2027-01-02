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


def dedicated(name):
    with (LAB / "scenarios" / (name + ".sh")).open() as source:
        for line in source:
            if line.strip() == "# lab: dedicated":
                return True
            if line.strip() and not line.startswith("#"):
                break
    return False


def cpu_list(groups):
    return ",".join(str(cpu) for group in groups for cpu in group)


def cpu_sets():
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        siblings = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        cores.setdefault(siblings.read_text().strip(), []).append(cpu)
    return list(cores.values())


# Each entry lists LANs (one router and node apiece), extra services and
# scenarios. Unlisted scenarios get the complete topology. The memory probe
# selects its own services according to network size.
TOPOLOGIES = [
    ("", "", "approvals happy-eyeballs prometheus python-sdk sdk-regressions"),
    ("", "systemd", "get-script get-upgrade reinstall systemd"),
    ("a", "",
        "backup-restore docker-sidecar join-short kubernetes-operator kubernetes lock "
        "registration-rate restricted-network sdk-kotlin sdk-swift version-mismatch"),
    ("a", "node_a2",
        "direct-same-lan forward-ports lock-issuance path-candidates publish-persist state-rc1 stream-pin udp-dns "
        "udp-wireguard"),
    ("a", "node_a2 proxy", "proxy-persist"),
    ("a", "node_a2 systemd proxy", "settings"),
    ("a", "proxy", "multiaddr"),
    ("a", "systemd", "uninstall up-guard"),
    ("ab", "",
        "access-requests cli-diagnostics events-export hostile-server late-control-plane nc relay-e2e "
        "relay-pool relay-session token-brand topology tun-avoid-docker tun-avoid-fakeip-dns tun-avoid-fakeip "
        "tun-avoid-routes tun-avoid-runtime-dns-listen tun-avoid-runtime tun-avoid-tailscale "
        "tun-conflicts tun-device-lost tun-fallback-proxy tun-ipv6-leak tun-leak-guard tun-no-dns "
        "tun-refused tun-resolver-fails tun-stale-rule tun-tailscale tun"),
    ("ab", "node_a2", "forward-lan lock-members release-upgrade tun-docker-bridge tun-docker-dns tun-ipv6 tun-traceroute"),
    ("ab", "node_a2 proxy", "local-proxy several-networks"),
    ("ab", "node_b2", "daemon-cli"),
    ("ab", "proxy", "local-proxy-pac"),
    ("abc", "", "dns-conflict-hosts go-sdk node-sdk packet-abi sandbox-delegation tun-fakeip-restart"),
    ("abc", "node_a2 node_c2", "router-own-access"),
    ("abc", "node_a2 node_b2 systemd proxy", "dns-split"),
    ("abc", "systemd", "tun-dns"),
    ("abcd", "", "tun-custom-names tun-fakeip-churn tun-fakeip-ephemeral tun-routes udp-languages"),
    ("abcde", "", "multi-replica"),
    ("abcdef", "node_a2 node_b2 node_c2 node_standby", "cold-standby"),
    ("abg", "node_a2 node_ll router_i proxy", "network-restricted"),
    ("abcdefjklmnop", "router_ni router_oi", "idle-probing"),
    ("abce", "node_a2", "router"),
    ("abce", "node_c2", "key-rotation"),
    ("abd", "", "control-failover exit-node-select ingress tun-fakeip"),
    ("abd", "node_a2", "udp-datagrams"),
    ("abde", "node_a2", "shutdown-delivery"),
    ("abde", "node_b2 proxy", "sdk-services"),
    ("ab", "node_standby", "control-moves"),
    ("abde", "node_standby", "relay-multihop"),
    ("abe", "node_a2", "interactive-under-load"),
    ("abe", "node_a2 node_b2", "ambiguous-route"),
    ("abe", "node_b2", "expose-all"),
    ("ad", "",
        "direct-forged-liveness direct-upload-loss exit-icmp exit-traceroute full-tunnel "
        "full-tunnel-ipv6 hole-punch mtu-partial-blackhole route-change-upload "
        "router-runtime"),
    ("ad", "node_a2", "node-sharing relay-dnat"),
    ("ad", "node_ds router_ds", "nat-asymmetric"),
    ("ade", "", "pmtu-df policed-upload whole-device-online"),
    ("ad", "node_standby", "path-choice path-choice-lossy-relay path-choice-new-direct path-choice-stalled-relay path-choice-upload peer-relay-policy peer-relay-selection"),
    ("adj", "node_standby", "peer-relay-chain peer-relay-stall"),
    ("d", "systemd", "exit-node-service"),
    ("ae", "proxy", "proxy-protocol"),
    ("aef", "", "cross-org"),
    ("ah", "node_a2 node_ds node_v6 router_ds router_v6", "ipv6"),
    ("ah", "node_a2 proxy", "single-port"),
    ("b", "systemd", "dns-conflict-readonly dns-conflict-resolved dns-resolved-stopped"),
    ("be", "", "relay-failover relay-stats roaming symmetric"),
    ("cf", "", "udp-blocked"),
    ("be", "node_b2", "pq-kx"),
    ("be", "node_b2 proxy", "expose-extras"),
    ("bej", "", "peer-relay-optout"),
    ("bejk", "", "peer-relay-evil peer-relay-nat"),
    ("e", "", "cross-org-audit subagent-delegation"),
    ("ef", "", "cross-org-adversarial"),
    ("f", "", "sandbox"),
    ("klm", "node_roam", "power-modes"),
]


def services(name):
    for lans, extras, scenarios in TOPOLOGIES:
        if name in scenarios.split():
            hosts = [f"{kind}_{lan}" for lan in lans for kind in ("router", "node")]
            return " ".join(["node_wan", *hosts, *extras.split()])
    return ""


def run(slot, phase, names, row=None, **options):
    env = dict(os.environ, LAB_SLOT=str(slot), LAB_LOCK_HELD="1", LAB_PARALLEL="1",
               LAB_PHASE=phase, LAB_ROW=str(row), COMPOSE_PARALLEL_LIMIT="1")
    env.update(options)
    cmd = [LAB / "run-all.sh", "--exact", *names]
    if phase == "preflight":
        cmd = [LAB / f"{phase}.sh"]
    elif phase in {"scenario", "probe"}:
        groups = CPUS[slot]
        env.update(LAB_CPUSET=cpu_list(groups), LAB_SERVICES=services(names[0]))
        # Keep the competing traffic generator off the measured pair and
        # relay for both windows, so it cannot steal their CPU time.
        if names[0] == "relay-limits" and len(groups) >= 2:
            split = len(groups) // 2
            env.update(LAB_CPUSET_E=cpu_list(groups[:split]),
                       LAB_CPUSET_WAN=cpu_list(groups[split:]))
        if env.get("SDK_MEMORY_STAGE") != "build":
            env.update(LAB_DOCKER=shutil.which("docker"),
                       PATH=f"{LAB}/lib/slot-bin:{env['PATH']}")
        if phase == "probe":
            env["LAB_PHASE"] = "scenario"
            env["SDK_MEMORY_SOURCE"] = str(ROOT / "target/memory-source")
            env["SDK_MEMORY_GO_BIN"] = str(work(int(os.getenv("LAB_SLOT", "1"))) / "sdk-memory/go-bin")
            cmd = ["bash", LAB / "scenarios/sdk-memory.sh"]
    result = subprocess.run(cmd, env=env, cwd=ROOT, stdin=subprocess.DEVNULL)
    if phase != "scenario" or not row.exists():
        result.check_returncode()
    return result.returncode


CPUS = {}


def memory_jobs(limit):
    # Go and Kotlin each do three cold starts per size. Give their large
    # networks a head start when there are enough independent slots.
    groups = ["node swift", "go", "kotlin", "rust cli", "python"]
    count = min(limit, len(groups))
    jobs = [(" ".join(groups[i::count]), "") for i in range(count)]
    sizes = os.getenv("SDK_MEMORY_SIZES", "10 200").split()
    if len(sizes) > 1:
        for i in (1, 2):
            if len(jobs) == limit:
                break
            jobs[i] = (groups[i], sizes[0])
            jobs.append((groups[i], " ".join(sizes[1:])))
    return jobs


def network_backlog():
    # ifupdown can spawn a route dump for every veth hotplug. A short burst
    # is normal. Sustained queues made even a teardown exceed 90 seconds.
    queries = subprocess.run(["ps", "-C", "ifquery", "-o", "stat=,etimes="],
                             stdout=subprocess.PIPE, text=True)
    return sum(state.startswith("D") and int(age) >= 30
               for state, age in (line.split() for line in queries.stdout.splitlines()))


def schedule(pool, slots, names, tmp, probes):
    pending = names.copy()
    active = {}
    failed = False
    remaining = len(probes)
    if probes:
        pending.remove("sdk-memory")
        started = time.monotonic()
        probe_failed = False
        for slot, (sdks, sizes) in zip(slots, probes):
            print(f"slot {slot}: sdk-memory {sdks} {sizes}", flush=True)
            task = pool.submit(run, slot, "probe", ["sdk-memory"], SDK_MEMORY_SDKS=sdks,
                               SDK_MEMORY_STAGE="measure", SDK_MEMORY_PART_SIZES=sizes)
            active[None, task] = slot
    limit = len(slots)
    while pending or active:
        # Let running measurements finish. Keep one slot moving even if
        # unrelated work on the host keeps the queue full.
        if pending and len(slots) > 1:
            blocked_queries = network_backlog()
            new_limit = 1 if blocked_queries >= 64 else len(slots)
            if limit != new_limit:
                limit = new_limit
                print(f"Host network queries blocked: {blocked_queries}, concurrency: {limit}", flush=True)
        for slot in slots:
            if len(active) >= limit:
                break
            if slot in active.values() or (remaining and slot == slots[0]):
                continue
            busy = {name for name, _ in active}
            blocked = set().union(*(group for group in GROUPS if group & busy))
            name = next((n for n in pending if n not in blocked), None)
            if name is None:
                break
            pending.remove(name)
            label = " (dedicated)" if dedicated(name) else ""
            print(f"slot {slot}: {name}{label}", flush=True)
            task = pool.submit(run, slot, "scenario", [name], tmp / name)
            active[name, task] = slot
        done, _ = wait([t for _, t in active], return_when=FIRST_COMPLETED)
        for name, task in list(active):
            if task in done:
                slot = active.pop((name, task))
                if name is None:
                    remaining -= 1
                    if task.exception():
                        print(task.exception(), file=sys.stderr)
                        probe_failed = True
                    if not remaining:
                        parts = " ".join(map(str, slots[:len(probes)]))
                        merge = pool.submit(run, slots[0], "scenario", ["sdk-memory"],
                                            tmp / "sdk-memory", SDK_MEMORY_STAGE="merge",
                                            SDK_MEMORY_PARTS=parts, SDK_MEMORY_FAILED=str(int(probe_failed)),
                                            LAB_ELAPSED=str(int(time.monotonic() - started)))
                        active["sdk-memory", merge] = slots[0]
                    continue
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
    cores = cpu_sets()
    first = int(os.getenv("LAB_SLOT", "1"))
    if args.j is None:
        args.j = min(8, len(cores), 56 - first)
    if args.j < 1 or first < 1 or first + args.j > 56:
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
        split_memory = ("sdk-memory" in names and not os.getenv("SDK_MEMORY_SDKS")
                        and not os.getenv("SDK_MEMORY_SOURCE"))
        probes = memory_jobs(args.j) if split_memory else []
        count = len(names) + max(0, len(probes) - 1)
        slots = range(first, first + min(args.j, count))
        if len(slots) > len(cores):
            parser.error("each slot needs at least one CPU core")
        for i, slot in enumerate(slots):
            CPUS[slot] = cores[i::len(slots)]
            print(f"slot {slot}: CPUs {cpu_list(CPUS[slot])}", flush=True)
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
        # The host-network TUN reads the host routing table. Start it with
        # the long measurements, before short scenarios churn veth pairs.
        # Also exercise relay fallback before the host accumulates route
        # queries. Its keepalive budget is part of the test.
        priority = {"docker-tun": 0, "nat-asymmetric": 1}
        ordered = sorted(names, key=lambda n: (priority.get(n, 2), -durations.get(n, float("inf")), n))
        started = time.monotonic()
        with ThreadPoolExecutor(5) as builds:
            if split_memory:
                source = ROOT / "target/memory-source"
                if source.exists():
                    shutil.rmtree(source)
                shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns(".git", "target", "node_modules", ".gradle", ".build"))
                (source / "target").mkdir()
            # CLI and unwinding binaries have independent Cargo targets.
            jobs = [builds.submit(run, first, phase, ordered) for phase in ("cli", "programs", "build", "examples")]
            if split_memory:
                jobs.append(builds.submit(run, first, "probe", ["sdk-memory"], SDK_MEMORY_STAGE="build"))
            for job in jobs:
                job.result()
        print(f"Build finished in {time.monotonic() - started:.1f}s", flush=True)
        started = time.monotonic()
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        with ThreadPoolExecutor(len(slots)) as pool:
            failed = schedule(pool, slots, ordered, tmp, probes)
        print(f"Scenarios finished in {time.monotonic() - started:.1f}s", flush=True)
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
