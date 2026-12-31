#!/usr/bin/env python3
"""Checks that a connection which broke off never looks finished.

  cut_off.py serve PORT        the service; ends or breaks connections as asked
  cut_off.py check HOST PORT   the client; prints one "case=result" per line

A transfer that ended must be read to its end of file. One that was reset must
give what arrived before and then an error, on whichever side it broke off.
"""
import socket
import struct
import sys
import threading

DATA = b"x" * 200_000


def reset(connection):
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    connection.close()


def read_all(connection):
    """What arrived, and how it ended."""
    got = 0
    try:
        while data := connection.recv(65536):
            got += len(data)
        return got, "end"
    except TimeoutError:
        return got, "timeout"
    except OSError:
        return got, "error"


def serve(port):
    ends = {}

    def handle(connection):
        connection.settimeout(20)
        what = connection.recv(16).decode()
        if what == "result":
            connection.sendall(ends.get("client", "nothing").encode())
            connection.close()
        elif what == "end":
            connection.sendall(DATA)
            connection.close()
        elif what == "break":
            connection.sendall(DATA)
            reset(connection)
        elif what == "client":
            connection.sendall(b"go")
            ends["client"] = read_all(connection)[1]
            connection.close()

    listener = socket.create_server(("127.0.0.1", port))
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=handle, args=(connection,), daemon=True).start()


def check(host, port):
    import time

    def ask(what):
        connection = socket.create_connection((host, port), timeout=15)
        connection.sendall(what.encode())
        return connection

    def result(got, wanted):
        return "ok" if got == wanted else f"got-{got}"

    print("service-ends=" + result(read_all(ask("end")), (len(DATA), "end")))
    # A reset may overtake the tail of what was sent before it, as it does on
    # any network. The end must be an error all the same.
    print("service-breaks=" + result(read_all(ask("break"))[1], "error"))
    for how, wanted in ((socket.socket.close, "end"), (reset, "error")):
        connection = ask("client")
        connection.recv(2)
        connection.sendall(b"half")
        time.sleep(0.5)
        how(connection)
        time.sleep(2)
        got = ask("result").recv(16).decode()
        name = "client-ends" if wanted == "end" else "client-breaks"
        print(f"{name}={result(got, wanted)}")


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]))
else:
    check(sys.argv[2], int(sys.argv[3]))
