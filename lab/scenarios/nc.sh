#!/usr/bin/env bash
# nc: raw TCP streaming with `latchet nc` over real nodes.
#
# Two daemons join a real control plane and relay without TUN mode. Node B
# exposes an ephemeral sshd and TCP test servers; node A connects with
# `ssh -o ProxyCommand='latchet nc %h %p'`, runs a 4 MiB upload (with early
# peer write-half close) and a 4 MiB download, and kills `latchet nc` during a
# stalled transfer to confirm the daemon tears down the peer connection.
#
# Usage: lab/scenarios/nc.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SCENARIO="nc"

detail=""
ok=true
result_emitted=0

finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        local where
        where="$(printf '%s' "${BASH_COMMAND:-unknown}" | tr '\n' ' ' | tr -d '"\\' | cut -c1-160)"
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none}; near: ${where})"
    fi
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

cleanup() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet up' >/dev/null 2>&1
            pkill -9 -f '[l]atchet nc' >/dev/null 2>&1
            pkill -9 -f '/tmp/nc-sshd/sshd_config' >/dev/null 2>&1
            pkill -9 -f '/tmp/nc-servers.py' >/dev/null 2>&1
            rm -rf /tmp/state-a /tmp/state-b /tmp/nc-sshd /tmp/nc-* /tmp/daemon-*.out /tmp/daemon-*.log
            true
        " >/dev/null 2>&1 || true
    done
}
trap 'finish; cleanup' EXIT

wait_socket() {
    local service="$1" path="$2" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check "$service" test -S "$path"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

wait_ready() {
    local service="$1" state_dir="$2" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" status --ready --state-dir "$state_dir" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

wait_peer_online() {
    local service="$1" state_dir="$2" peer="$3" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" peers --json --state-dir "$state_dir" 2>/dev/null | \
            python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(p.get('name')=='$peer' and p.get('online') for p in d.get('peers',[])) else 1)" 2>/dev/null; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

# 1. Control plane and relay ready.
lab_reset || { result_emitted=1; lab_result "$SCENARIO" false "the lab did not start"; exit 1; }
lab_network_init || { result_emitted=1; lab_result "$SCENARIO" false "the network could not be initialised"; exit 1; }
lab_server_start || { result_emitted=1; lab_result "$SCENARIO" false "the control plane did not start"; exit 1; }
pass_step "network"

# 2. Start node B and node A daemons in non-TUN mode.
lab_compose exec -T node_b sh -c "rm -rf /tmp/state-b /tmp/daemon-b.out /tmp/daemon-b.log" >/dev/null 2>&1 || true
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-b --name b >/tmp/daemon-b.out 2>/tmp/daemon-b.log"

lab_compose exec -T node_a sh -c "rm -rf /tmp/state-a /tmp/daemon-a.out /tmp/daemon-a.log" >/dev/null 2>&1 || true
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-a --name a >/tmp/daemon-a.out 2>/tmp/daemon-a.log"

if wait_socket node_b /tmp/state-b/daemon.sock && wait_ready node_b /tmp/state-b && \
   wait_socket node_a /tmp/state-a/daemon.sock && wait_ready node_a /tmp/state-a && \
   wait_peer_online node_a /tmp/state-a b; then
    pass_step "daemons"
else
    fail_step "daemons" "daemons or peer visibility did not become ready"
fi

# 3. Real SSH over `ProxyCommand='latchet nc %h %p'`.
if [ "$ok" = true ]; then
    lab_compose exec -T node_b sh -c "
        rm -rf /tmp/nc-sshd
        mkdir -p /tmp/nc-sshd /run/sshd
        ssh-keygen -q -t ed25519 -N '' -f /tmp/nc-sshd/host_ed25519_key
        ssh-keygen -q -t ed25519 -N '' -f /tmp/nc-sshd/client_ed25519
        cp /tmp/nc-sshd/client_ed25519.pub /tmp/nc-sshd/authorized_keys
        chmod 600 /tmp/nc-sshd/authorized_keys /tmp/nc-sshd/host_ed25519_key /tmp/nc-sshd/client_ed25519
        cat > /tmp/nc-sshd/sshd_config <<'EOF'
Port 2222
ListenAddress 127.0.0.1
HostKey /tmp/nc-sshd/host_ed25519_key
AuthorizedKeysFile /tmp/nc-sshd/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin prohibit-password
StrictModes no
PidFile /tmp/nc-sshd/sshd.pid
EOF
    "
    lab_exec_detached node_b sh -c "exec /usr/sbin/sshd -D -e -f /tmp/nc-sshd/sshd_config >/tmp/nc-sshd/sshd.log 2>&1"
    client_key="$(lab_compose exec -T node_b cat /tmp/nc-sshd/client_ed25519)"
    printf '%s\n' "$client_key" | lab_compose exec -T node_a sh -c "cat > /tmp/nc-client.key && chmod 600 /tmp/nc-client.key"

    if lab_compose exec -T node_b "$LATCHET" expose add 22 127.0.0.1:2222 --state-dir /tmp/state-b --json >/dev/null 2>&1; then
        sleep 0.5
        ssh_out="$(lab_compose exec -T node_a ssh \
            -i /tmp/nc-client.key \
            -o BatchMode=yes \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=20 \
            -o "ProxyCommand=$LATCHET nc --state-dir /tmp/state-a %h %p" \
            root@b "echo ssh-via-nc-ok" 2>/tmp/nc-ssh.err || true)"
        if [ "$(printf '%s' "$ssh_out" | tr -d '\r\n')" = "ssh-via-nc-ok" ]; then
            pass_step "ssh-proxycommand"
        else
            fail_step "ssh-proxycommand" "unexpected ssh output: ${ssh_out:-empty}"
        fi
    else
        fail_step "ssh-proxycommand" "expose add 22 failed"
    fi
fi

# 4. Large upload (with early peer write-half close) and large download (4 MiB each).
if [ "$ok" = true ]; then
    lab_compose exec -T node_b sh -c "cat > /tmp/nc-servers.py <<'PY'
import hashlib, os, socket, threading, time

# Generate 4 MiB download payload.
dl_path = '/tmp/nc-download.bin'
dl_data = os.urandom(4 * 1024 * 1024)
with open(dl_path, 'wb') as f:
    f.write(dl_data)
with open('/tmp/nc-download.sha256', 'w') as f:
    f.write(hashlib.sha256(dl_data).hexdigest())

def upload_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 19001))
    s.listen(4)
    while True:
        conn, _ = s.accept()
        try:
            # Close our write half immediately so the client must finish uploading
            # even after seeing peer write-half EOF.
            conn.shutdown(socket.SHUT_WR)
            h = hashlib.sha256()
            total = 0
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
            if total > 0:
                with open('/tmp/nc-upload.result', 'w') as f:
                    f.write(f'{total} {h.hexdigest()}\n')
        except OSError:
            pass
        finally:
            conn.close()

def download_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 19002))
    s.listen(4)
    while True:
        conn, _ = s.accept()
        try:
            conn.sendall(dl_data)
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            conn.close()

def stall_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.bind(('127.0.0.1', 19003))
    s.listen(4)
    while True:
        conn, _ = s.accept()
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            # Read one small chunk so the stream is established, then stop reading
            # to stall the client's upload until the client has been killed.
            first = conn.recv(1024)
            if not first:
                continue
            with open('/tmp/nc-stall.state', 'w') as f:
                f.write('accepted\n')
            deadline = time.monotonic() + 30.0
            while not os.path.exists('/tmp/nc-stall.drain') and time.monotonic() < deadline:
                time.sleep(0.05)
            # Drain any bytes already buffered in node_b's TCP send queue so
            # node_b's proxy observes the QUIC reset from node_a and closes TCP.
            conn.settimeout(10.0)
            total = len(first)
            closed = False
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        closed = True
                        break
                    total += len(chunk)
            except ConnectionResetError:
                closed = True
            except socket.timeout:
                closed = False
            with open('/tmp/nc-stall.state', 'w') as f:
                f.write(f'closed {total}\n' if closed else f'timeout {total}\n')
        except OSError:
            pass
        finally:
            conn.close()

for fn in (upload_server, download_server, stall_server):
    threading.Thread(target=fn, daemon=True).start()

while True:
    time.sleep(60)
PY"
    lab_exec_detached node_b sh -c "exec python3 /tmp/nc-servers.py >/tmp/nc-servers.log 2>&1"
    sleep 0.5

    lab_compose exec -T node_b "$LATCHET" expose add 9001 127.0.0.1:19001 --state-dir /tmp/state-b --json >/dev/null 2>&1
    lab_compose exec -T node_b "$LATCHET" expose add 9002 127.0.0.1:19002 --state-dir /tmp/state-b --json >/dev/null 2>&1
    lab_compose exec -T node_b "$LATCHET" expose add 9003 127.0.0.1:19003 --state-dir /tmp/state-b --json >/dev/null 2>&1
    sleep 0.5

    # 4a. Large upload (4 MiB).
    upload_expected="$(lab_compose exec -T node_a python3 -c "
import hashlib, os
data = os.urandom(4 * 1024 * 1024)
open('/tmp/nc-upload.bin', 'wb').write(data)
print(len(data), hashlib.sha256(data).hexdigest())
" | tr -d '\r\n')"
    if lab_compose exec -T node_a sh -c "$LATCHET nc --state-dir /tmp/state-a b 9001 < /tmp/nc-upload.bin > /tmp/nc-upload.out 2> /tmp/nc-upload.err"; then
        upload_got=""
        for _ in $(seq 1 30); do
            upload_got="$(lab_compose exec -T node_b cat /tmp/nc-upload.result 2>/dev/null | tr -d '\r\n' || true)"
            [ -n "$upload_got" ] && break
            sleep 0.2
        done
        if [ "$upload_got" = "$upload_expected" ]; then
            pass_step "large-upload"
        else
            fail_step "large-upload" "expected '$upload_expected', got '${upload_got:-empty}'"
        fi
    else
        fail_step "large-upload" "latchet nc upload failed"
    fi

    # 4b. Large download (4 MiB).
    dl_expected="$(lab_compose exec -T node_b cat /tmp/nc-download.sha256 | tr -d '\r\n')"
    if lab_compose exec -T node_a sh -c "$LATCHET nc --state-dir /tmp/state-a b 9002 < /dev/null > /tmp/nc-downloaded.bin 2> /tmp/nc-download.err"; then
        dl_got="$(lab_compose exec -T node_a python3 -c "
import hashlib
data = open('/tmp/nc-downloaded.bin', 'rb').read()
print(hashlib.sha256(data).hexdigest())
" | tr -d '\r\n')"
        if [ "$dl_got" = "$dl_expected" ]; then
            pass_step "large-download"
        else
            fail_step "large-download" "expected sha256 '$dl_expected', got '${dl_got:-empty}'"
        fi
    else
        fail_step "large-download" "latchet nc download failed"
    fi
fi

# 5. Kill client during a stalled transfer and verify the peer connection closes promptly.
if [ "$ok" = true ]; then
    lab_compose exec -T node_b rm -f /tmp/nc-stall.state /tmp/nc-stall.drain >/dev/null 2>&1 || true
    lab_exec_detached node_a sh -c "
        dd if=/dev/zero bs=65536 count=512 2>/dev/null | $LATCHET nc --state-dir /tmp/state-a b 9003 >/dev/null 2>&1 &
        echo \$! > /tmp/nc-stall.pid
        wait
    "
    accepted=0
    for _ in $(seq 1 50); do
        state="$(lab_compose exec -T node_b cat /tmp/nc-stall.state 2>/dev/null | tr -d '\r\n' || true)"
        if [ "$state" = "accepted" ]; then
            accepted=1
            break
        fi
        sleep 0.2
    done
    if [ "$accepted" -ne 1 ]; then
        fail_step "kill-stalled-transfer" "stall server never saw accepted connection"
    else
        # Allow the upload pipe to fill and stall on the peer write.
        sleep 0.8
        lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet nc' >/dev/null 2>&1 || true"
        lab_compose exec -T node_b touch /tmp/nc-stall.drain >/dev/null 2>&1 || true
        closed=0
        for _ in $(seq 1 50); do
            state="$(lab_compose exec -T node_b cat /tmp/nc-stall.state 2>/dev/null | tr -d '\r\n' || true)"
            case "$state" in
                closed\ *)
                    closed=1
                    break
                    ;;
                timeout\ *)
                    break
                    ;;
            esac
            sleep 0.2
        done
        if [ "$closed" -eq 1 ] && lab_compose exec -T node_a "$LATCHET" status --json --state-dir /tmp/state-a >/dev/null 2>&1; then
            pass_step "kill-stalled-transfer"
        else
            fail_step "kill-stalled-transfer" "peer connection did not close after client kill (state=${state:-empty})"
        fi
    fi
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
