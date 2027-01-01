#!/usr/bin/env bash
# Shared by the path-choice scenarios. node_a reaches the node "target" on
# node_d directly, or through the peer relay on node_standby; each way has its
# own delay. A steady flow of requests runs meanwhile.
# Usage: source it after lib.sh and tun-lib.sh.

pc_finish() {
    local rc=$?
    ((rc)) && step="$step $(pc_requests 2>/dev/null)"
    lab_stop_helpers node_a node_d node_wan node_standby
    if ((rc)); then lab_result "$SCENARIO" false "$step"; else lab_result "$SCENARIO" true "$step"; fi
}

pc_caller() { lab_exec node_a "$LATCHET" --json --state-dir /tmp/caller "$@"; }

# pc_delay direct|relay DELAY
pc_delay() {
    local band=3
    [[ $1 == relay ]] && band=2
    lab_exec node_a tc qdisc change dev eth0 parent "1:$band" handle "${band}0:" netem delay "$2"
}

# pc_setup DIRECT_DELAY RELAY_DELAY
pc_setup() {
    tl_setup
    lab_exec node_a sh -ec "
        tc qdisc add dev eth0 root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        tc qdisc add dev eth0 parent 1:2 handle 20: netem delay $2
        tc qdisc add dev eth0 parent 1:3 handle 30: netem delay $1
        tc filter add dev eth0 protocol ip parent 1: prio 1 u32 match ip dst $LAB_NET_WAN.21/32 flowid 1:2
        tc filter add dev eth0 protocol ip parent 1: prio 2 u32 match ip dst $LAB_NET_WAN.13/32 flowid 1:3
    "
    tl_up node_standby edge /tmp/edge
    tl_peer node_d target /tmp/target
    tl_up node_a caller /tmp/caller
    pc_caller forward add 18080 target:8000 >/dev/null
    lab_exec node_a sh -c 'cat > /tmp/pc-traffic.py; rm -f /tmp/pc-stop /tmp/pc-state' <<'PY'
import json, os, subprocess, sys, threading, time, urllib.request
LATCHET = sys.argv[1]
done = [0, 0]
moves = []
times = {}
path_now = None
def watch():
    global path_now
    last = None
    while not os.path.exists("/tmp/pc-stop"):
        out = subprocess.run([LATCHET, "--json", "--state-dir", "/tmp/caller", "peers"], capture_output=True, text=True).stdout
        try:
            path = next(p["path"] for p in json.loads(out)["peers"] if p["name"] == "target").split(":")[0]
        except (ValueError, StopIteration, KeyError):
            path = None
        if path and path != last and (last or path == "direct"):
            if last is not None:
                moves.append((round(time.monotonic() - start, 1), path))
            last = path_now = path
        with open("/tmp/pc-state.new", "w") as f:
            json.dump({"path": last, "moves": moves, "done": done[0], "failed": done[1],
                       "ms": {k: round(1000 * sum(v) / len(v)) for k, v in times.items() if v}}, f)
        os.rename("/tmp/pc-state.new", "/tmp/pc-state")
        time.sleep(0.5)
start = time.monotonic()
threading.Thread(target=watch).start()
while not os.path.exists("/tmp/pc-stop"):
    request = urllib.request.Request("http://127.0.0.1:18080/", headers={"X-Pad": "x" * 700})
    path, began = path_now, time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            assert response.read() == b"target\n"
        done[0] += 1
        times.setdefault(path or "none", []).append(time.monotonic() - began)
    except Exception as error:
        done[1] += 1
        print(round(time.monotonic() - start, 1), error, flush=True)
    time.sleep(0.05)
PY
    lab_exec_detached node_a sh -c "python3 /tmp/pc-traffic.py $LATCHET >/tmp/pc-traffic.out 2>&1"
}

pc_state() { lab_exec node_a python3 -c "import json; s=json.load(open('/tmp/pc-state')); print($1)"; }
pc_moves() { pc_state 'len(s["moves"])'; }
pc_requests() { pc_state '"requests=%d failed=%d at=%s ms=%s" % (s["done"], s["failed"], s["moves"], s["ms"])'; }

# pc_wait direct|peer-relay SECONDS
pc_wait() {
    local deadline=$((SECONDS + $2))
    until [[ $(pc_state 's["path"]' 2>/dev/null) == "$1" ]]; do
        ((SECONDS < deadline)) || { return 1; }
        sleep 1
    done
}

pc_traffic_stop() { lab_exec node_a touch /tmp/pc-stop; sleep 1; }
