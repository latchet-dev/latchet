"""Load and servers for whole-device-online: the "internet" side and the device side.

Server: serve-tcp, serve-bulk and serve-udp, one process each so they do not
share an interpreter lock. Device: burst, down, up, udp, lookups,
attempt, probe, hold.
Every device command prints one JSON object as its last line.
"""
import asyncio
import json
import resource
import selectors
import socket
import struct
import sys
import threading
import time

TCP_PORTS = range(8000, 8008)
HOSTS = [f"203.0.113.{n}" for n in range(10, 60)]
BULK_ADDRESS = ("203.0.113.9", 8080)
UDP_HOSTS = HOSTS[:10]
UDP_PORTS = range(9000, 9010)
SO_RCVBUFFORCE = 33
SO_SNDBUFFORCE = 32


def now():
    return time.monotonic()


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * fraction))] if ordered else None


def ms(seconds):
    return None if seconds is None else round(seconds * 1000)


def big_buffers(sock):
    # The generator must not be the place where datagrams are lost.
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 4 << 20)
    sock.setsockopt(socket.SOL_SOCKET, SO_SNDBUFFORCE, 4 << 20)


# --- internet side ----------------------------------------------------------

async def serve_tcp():
    async def handle(reader, writer):
        try:
            if await reader.readline():
                writer.write(writer.get_extra_info("peername")[0].encode() + b"\n")
                while line := await reader.readline():
                    writer.write(line)
                    await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    for port in TCP_PORTS:
        await asyncio.start_server(handle, "0.0.0.0", port, backlog=1024)
    await asyncio.Event().wait()


def bulk_connection(conn):
    with conn:
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                part = conn.recv(4096)
                if not part:
                    return
                head += part
            head, rest = head.split(b"\r\n\r\n", 1)
            if head.startswith(b"GET /down"):
                conn.sendall(b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n")
                block = bytes(65536)
                while True:
                    conn.sendall(block)
            total, gap, last = len(rest), 0.0, now()
            first = last
            while part := conn.recv(65536):
                moment = now()
                gap = max(gap, moment - last)
                last = moment
                total += len(part)
            body = json.dumps({"bytes": total, "seconds": last - first, "gap": gap}).encode()
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        except OSError:
            pass


def serve_bulk():
    server = socket.create_server(("0.0.0.0", BULK_ADDRESS[1]), backlog=64)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=bulk_connection, args=(conn,), daemon=True).start()


def serve_udp():
    selector = selectors.DefaultSelector()
    # One socket per address, so that a reply leaves from the address that was asked.
    for host in UDP_HOSTS:
        for port in UDP_PORTS:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            big_buffers(sock)
            sock.bind((host, port))
            sock.setblocking(False)
            selector.register(sock, selectors.EVENT_READ)
    received = 0
    while True:
        for key, _ in selector.select():
            sock = key.fileobj
            while True:
                try:
                    data, peer = sock.recvfrom(2048)
                except BlockingIOError:
                    break
                if data == b"count":
                    sock.sendto(str(received).encode(), peer)
                    continue
                received += 1
                try:
                    sock.sendto(data, peer)
                except OSError:
                    pass


# --- device side ------------------------------------------------------------

async def burst(count, spread, hold, black_holes, black_target, expected_source):
    """`count` connections started within `spread` seconds, kept open `hold` seconds."""
    start = now()
    first_byte, errors, sources, survived, failed_at = [], {}, set(), 0, []
    black = {"started": 0, "ended": 0, "answered": 0, "ended_after": []}

    def fail(stage, error):
        name = f"{stage}:{type(error).__name__}"
        errors[name] = errors.get(name, 0) + 1
        failed_at.append(round(now() - start, 1))

    async def one(index):
        nonlocal survived
        await asyncio.sleep(index * spread / count)
        host, port = HOSTS[index % len(HOSTS)], TCP_PORTS[index % len(TCP_PORTS)]
        began, stage, writer = now(), "connect", None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 15)
            stage = "first-byte"
            writer.write(b"hello\n")
            source = await asyncio.wait_for(reader.readline(), 15)
            if not source.endswith(b"\n"):
                raise EOFError
            first_byte.append(now() - began)
            sources.add(source.decode().strip())
            stage = "held"
            while now() - start < hold:
                await asyncio.sleep(min(5.0, max(0.1, hold - (now() - start))))
                writer.write(b"ping\n")
                if await asyncio.wait_for(reader.readline(), 10) != b"ping\n":
                    raise EOFError
            survived += 1
        except (OSError, EOFError, asyncio.TimeoutError) as error:
            fail(stage, error)
        finally:
            if writer:
                writer.close()

    async def black_hole(index):
        await asyncio.sleep(index * spread / black_holes)
        began, writer = now(), None
        black["started"] += 1
        try:
            reader, writer = await asyncio.open_connection(black_target[0], black_target[1])
            writer.write(b"hello\n")
            if await reader.read(1):
                black["answered"] += 1
        except OSError:
            pass
        finally:
            if writer:
                writer.close()
        black["ended"] += 1
        black["ended_after"].append(now() - began)

    waiting = [asyncio.create_task(black_hole(i)) for i in range(black_holes)]
    await asyncio.gather(*(one(i) for i in range(count)))
    for task in waiting:
        task.cancel()
    ended = black.pop("ended_after")
    black["ended_after_ms"] = [ms(min(ended, default=None)), ms(max(ended, default=None))]
    return {
        "count": count,
        "first_bytes": len(first_byte),
        "survived": survived,
        "within_2s": sum(1 for value in first_byte if value <= 2.0),
        "first_byte_ms": {"p50": ms(percentile(first_byte, 0.5)), "p99": ms(percentile(first_byte, 0.99)),
                          "max": ms(max(first_byte, default=None))},
        "errors": errors,
        "failed_between_s": [min(failed_at, default=None), max(failed_at, default=None)],
        "wrong_source": sorted(sources - {expected_source}),
        "black_holes": black,
    }


def open_bulk(request, timeout=30):
    sock = socket.create_connection(BULK_ADDRESS, timeout=timeout)
    sock.sendall(request)
    return sock


def down(seconds, progress):
    """Reads for `seconds`; `progress` gets "elapsed bytes" lines for the caller to watch."""
    total, gap, error = 0, 0.0, None
    start = last = now()
    reported = 0.0
    log = open(progress, "w") if progress else None
    try:
        with open_bulk(b"GET /down HTTP/1.0\r\n\r\n") as sock:
            start = last = now()
            while last - start < seconds:
                sock.settimeout(max(0.1, seconds - (last - start)))
                try:
                    part = sock.recv(65536)
                except socket.timeout:
                    break
                if not part:
                    error = "closed"
                    break
                moment = now()
                gap = max(gap, moment - last)
                last = moment
                total += len(part)
                if log and moment - reported >= 0.2:
                    reported = moment
                    log.write(f"{moment - start:.1f} {total}\n")
                    log.flush()
    except OSError as failure:
        error = type(failure).__name__
    elapsed = now() - start
    return {"bytes": total, "seconds": round(elapsed, 2), "mbit": round(total * 8 / max(elapsed, 0.001) / 1e6, 1),
            # Silence up to the end of the window is an interruption too.
            "gap_s": round(max(gap, now() - last), 2), "error": error}


def up(seconds):
    sent = 0
    try:
        with open_bulk(b"POST /up HTTP/1.0\r\n\r\n") as sock:
            block, start = bytes(65536), now()
            while now() - start < seconds:
                sock.sendall(block)
                sent += len(block)
            sock.shutdown(socket.SHUT_WR)
            reply = b""
            while part := sock.recv(4096):
                reply += part
        stats = json.loads(reply.split(b"\r\n\r\n", 1)[1])
    except (OSError, ValueError, IndexError) as failure:
        return {"bytes": sent, "mbit": 0, "gap_s": seconds, "error": type(failure).__name__}
    return {"bytes": stats["bytes"], "seconds": round(stats["seconds"], 2),
            "mbit": round(stats["bytes"] * 8 / max(stats["seconds"], 0.001) / 1e6, 1),
            "gap_s": round(stats["gap"], 2), "error": None if stats["bytes"] >= sent else "truncated"}


def server_count(sock):
    for _ in range(5):
        sock.sendto(b"count", (UDP_HOSTS[0], UDP_PORTS[0]))
        try:
            data, _ = sock.recvfrom(64)
            return int(data)
        except (socket.timeout, ValueError):
            pass
    return None


def udp(flows, heavy, seconds, size):
    """`flows` source ports over `seconds`; the first `heavy` burst 64 datagrams every 50 ms."""
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.settimeout(1)
    before = server_count(control)
    selector = selectors.DefaultSelector()
    sent = [0] * flows
    got = [set() for _ in range(flows)]
    sockets, tried, errors = {}, [0] * flows, 0
    light = flows - heavy
    start = now()
    next_burst, burst_index = start, 0

    def send(index, data):
        nonlocal errors
        sock = sockets[index]
        sent[index] += 1
        try:
            sock.send(data)
        except OSError:
            errors += 1

    def open_flow(index):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        big_buffers(sock)
        sock.connect((UDP_HOSTS[index % len(UDP_HOSTS)], UDP_PORTS[(index // len(UDP_HOSTS)) % len(UDP_PORTS)]))
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ, index)
        sockets[index] = sock

    def drain(timeout):
        nonlocal errors
        for key, _ in selector.select(timeout):
            while True:
                try:
                    data = key.fileobj.recv(2048)
                except BlockingIOError:
                    break
                except OSError:
                    errors += 1
                    break
                if len(data) >= 8:
                    got[key.data].add(struct.unpack_from("!I", data, 4)[0])

    opened, retries = heavy, []
    for index in range(heavy):
        open_flow(index)
    while now() - start < seconds + 3:
        moment = now()
        if moment >= next_burst and moment - start < seconds:
            for index in range(heavy):
                for number in range(64):
                    send(index, struct.pack("!II", index, burst_index * 64 + number) + bytes(size - 8))
                drain(0)
            burst_index += 1
            next_burst += 0.05
        while opened < flows and moment - start >= (opened - heavy) * (seconds - 3) / max(light, 1):
            open_flow(opened)
            send(opened, struct.pack("!II", opened, 0) + bytes(size - 8 if opened % 2 else 200))
            tried[opened] = 1
            retries.append((moment + 1, opened))
            opened += 1
        # Like DNS or a QUIC handshake: ask again, and count every datagram sent.
        while retries and retries[0][0] <= moment:
            _, index = retries.pop(0)
            if not got[index] and tried[index] < 3:
                send(index, struct.pack("!II", index, tried[index]) + bytes(200))
                tried[index] += 1
                retries.append((moment + 1, index))
        drain(max(0.0, min(0.01, next_burst - now())))
    after = server_count(control)

    def loss(indexes):
        out = sum(sent[i] for i in indexes)
        back = sum(len(got[i]) for i in indexes)
        return {"sent": out, "echoed": back, "loss_pct": round(100 * (1 - back / max(out, 1)), 2)}

    return {
        "flows": flows,
        "answered": sum(1 for index in range(flows) if got[index]),
        "answered_first_try": sum(1 for index in range(heavy, flows) if 0 in got[index]),
        "all": loss(range(flows)),
        "heavy": loss(range(heavy)),
        "light": loss(range(heavy, flows)),
        "worst_heavy_pct": max((loss([i])["loss_pct"] for i in range(heavy)), default=0),
        "server_received": None if before is None or after is None else after - before,
        "send_errors": errors,
        "bursts": burst_index,
    }


def attempt(timeout):
    """One new connection: (worked, seconds until it worked or failed, how)."""
    began = now()
    try:
        with socket.create_connection((HOSTS[0], TCP_PORTS[0]), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"hello\n")
            if sock.recv(64):
                return True, now() - began, "ok"
            return False, now() - began, "closed"
    except OSError as error:
        return False, now() - began, type(error).__name__


def probe(limit):
    """New connections until one works."""
    start, attempts, last = now(), 0, None
    while now() - start < limit:
        worked, _, last = attempt(2)
        attempts += 1
        if worked:
            return {"worked_after_s": round(now() - start, 2), "attempts": attempts}
        time.sleep(0.25)
    return {"worked_after_s": None, "attempts": attempts, "last_error": last}


def lookups(count, seconds):
    """`count` source ports that send one datagram each, like name lookups, then one connection."""
    selector, answered, start = selectors.DefaultSelector(), set(), now()
    sent = 0
    while len(answered) < count and now() - start < seconds + 5:
        if sent < count and now() - start >= sent * seconds / count:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((UDP_HOSTS[sent % len(UDP_HOSTS)], UDP_PORTS[sent % len(UDP_PORTS)]))
            sock.send(struct.pack("!II", sent, 0))
            selector.register(sock, selectors.EVENT_READ, sent)
            sent += 1
        for key, _ in selector.select(0.001):
            key.fileobj.recv(2048)
            answered.add(key.data)
            selector.unregister(key.fileobj)
            key.fileobj.close()
    worked, took, how = attempt(10)
    return {"sent": sent, "answered": len(answered), "then": how, "worked": worked, "seconds": round(took, 2)}


def hold(seconds):
    """One established connection that says how and when it ended."""
    start = now()
    try:
        with socket.create_connection((HOSTS[1], TCP_PORTS[1]), timeout=10) as sock:
            sock.sendall(b"hello\n")
            sock.recv(64)
            print("open", flush=True)
            while now() - start < seconds:
                sock.sendall(b"ping\n")
                if not sock.recv(64):
                    return {"ended": "closed", "at": time.time()}
                time.sleep(0.2)
    except OSError as error:
        return {"ended": type(error).__name__, "at": time.time()}
    return {"ended": None, "at": time.time()}


def main():
    _, ceiling = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (ceiling, ceiling))
    command, args = sys.argv[1], sys.argv[2:]
    if command == "serve-tcp":
        asyncio.run(serve_tcp())
    elif command == "serve-bulk":
        serve_bulk()
    elif command == "serve-udp":
        serve_udp()
    elif command == "burst":
        host, port = args[4].rsplit(":", 1)
        result = asyncio.run(burst(int(args[0]), float(args[1]), float(args[2]), int(args[3]),
                                   (host, int(port)), args[5]))
        print(json.dumps(result))
    elif command == "down":
        print(json.dumps(down(float(args[0]), args[1] if len(args) > 1 else None)))
    elif command == "up":
        print(json.dumps(up(float(args[0]))))
    elif command == "udp":
        print(json.dumps(udp(int(args[0]), int(args[1]), float(args[2]), int(args[3]))))
    elif command == "attempt":
        worked, seconds, how = attempt(float(args[0]))
        print(json.dumps({"worked": worked, "seconds": round(seconds, 2), "how": how}))
    elif command == "probe":
        print(json.dumps(probe(float(args[0]))))
    elif command == "lookups":
        print(json.dumps(lookups(int(args[0]), float(args[1]))))
    elif command == "hold":
        print(json.dumps(hold(float(args[0]))))


if __name__ == "__main__":
    main()
