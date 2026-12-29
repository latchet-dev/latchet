#!/usr/bin/env python3
"""Run the device program against a stand-in gateway made with Python's ssl.

Usage: tests/e2e.py DEVICE_BINARY
       tests/e2e.py DEVICE_BINARY --measure MEASURE_BINARY

The stand-in follows docs/spec/mcu-gateway.md only as far as these tests need.
It is a test helper, not a gateway. Needs Python 3.9+ and the openssl tool.
"""

import base64
import hashlib
import os
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ALPN = "latchet-dev/1"
BINARY = None
MEASURE = None


def code(*spkis):
    text = base64.b32encode(hashlib.sha256(b"".join(spkis)).digest()[:10]).decode()
    return "-".join(text[i : i + 4] for i in range(0, 16, 4))


class Identity:
    """A self-signed gateway certificate made by openssl."""

    def __init__(self, directory, name, algorithm=("ec", "ec_paramgen_curve:prime256v1")):
        self.key = os.path.join(directory, name + ".key")
        self.cert = os.path.join(directory, name + ".crt")
        newkey = ["-newkey", algorithm[0]]
        if algorithm[1]:
            newkey += ["-pkeyopt", algorithm[1]]
        subprocess.run(["openssl", "req", "-x509", *newkey, "-nodes", "-keyout", self.key,
                        "-out", self.cert, "-days", "2", "-subj", "/CN=stand-in"],
                       check=True, capture_output=True)
        public = subprocess.run(["openssl", "x509", "-in", self.cert, "-noout", "-pubkey"],
                                check=True, capture_output=True, text=True).stdout
        self.spki = base64.b64decode("".join(public.split("\n")[1:-2]))


class Tls:
    """One accepted TLS connection, with close_notify and TCP end kept apart."""

    def __init__(self, sock, context):
        self.sock = sock
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.raw_eof = False

    def flush(self):
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)

    def drive(self, operation):
        while True:
            try:
                result = operation()
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(65536)
                if data:
                    self.incoming.write(data)
                elif self.raw_eof:
                    raise ConnectionError("end of file")
                else:
                    self.raw_eof = True
                    self.incoming.write_eof()

    def handshake(self):
        try:
            self.drive(self.tls.do_handshake)
        finally:
            try:
                self.flush()  # the alert
            except OSError:
                pass

    def recv(self, size=65536):
        """Returns b"" only for close_notify; a cut connection raises."""
        try:
            return self.drive(lambda: self.tls.read(size))
        except ssl.SSLZeroReturnError:
            return b""

    def recv_exact(self, size):
        data = b""
        while len(data) < size:
            part = self.recv(size - len(data))
            if not part:
                raise ConnectionError("closed")
            data += part
        return data

    def request(self):
        version, kind = self.recv_exact(2)
        if kind == 3:
            return (version, kind)
        port = int.from_bytes(self.recv_exact(2), "big")
        if kind == 2:
            return (version, kind, port)
        target = self.recv_exact(self.recv_exact(1)[0])
        return (version, kind, port, target.decode())

    def send(self, data):
        view = memoryview(data)
        while view:
            done = self.drive(lambda: self.tls.write(view[:4096]))
            view = view[done:]

    def close_notify(self):
        try:
            self.tls.unwrap()
        except (ssl.SSLWantReadError, ssl.SSLError):
            pass
        self.flush()


class Gateway:
    """Accepts connections and runs the queued handlers, one for each."""

    def __init__(self, identity, client_cert=None, alpn=(ALPN,), configure=None):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.num_tickets = 0
        self.context.load_cert_chain(identity.cert, identity.key)
        self.context.verify_mode = ssl.CERT_REQUIRED
        if client_cert:
            self.context.load_verify_locations(cadata=client_cert)
        if alpn:
            self.context.set_alpn_protocols(list(alpn))
        if configure:
            configure(self.context)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = "127.0.0.1:%d" % self.listener.getsockname()[1]
        self.handlers = []
        self.log = []
        self.hellos = []
        self.errors = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            with sock:
                sock.settimeout(20)
                self.hellos.append(sock.recv(4096, socket.MSG_PEEK))
                connection = Tls(sock, self.context)
                handler = self.handlers.pop(0) if self.handlers else None
                try:
                    connection.handshake()
                    self.log.append("handshake")
                    if handler:
                        handler(self, connection)
                except (OSError, ssl.SSLError) as error:
                    self.errors.append(str(error))

    def stop(self):
        self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()
        self.thread.join(30)


def answer(data, close=True):
    def handler(gateway, connection):
        gateway.log.append(connection.request())
        connection.send(data)
        if close:
            connection.close_notify()
            # Wait for the device to go away, so that no reset overtakes the data.
            try:
                connection.recv()
            except (OSError, ssl.SSLError):
                pass

    return handler


def echo(prefix):
    def handler(gateway, connection):
        gateway.log.append(connection.request())
        connection.send(prefix)
        total = 0
        while True:
            data = connection.recv()  # raises if the device cuts instead of closing
            if not data:
                break
            total += len(data)
            connection.send(data)
        gateway.log.append(("half-closed", total))
        connection.send(b"|after half close")
        connection.close_notify()

    return handler


def client_hello(record):
    """The offered values of a ClientHello, by extension number."""
    assert record[0] == 22 and record[5] == 1
    body = record[9:9 + int.from_bytes(record[6:9], "big")]
    at = 34
    at += 1 + body[at]
    length = int.from_bytes(body[at:at + 2], "big")
    suites = body[at + 2:at + 2 + length]
    at += 2 + length
    at += 1 + body[at]
    end = at + 2 + int.from_bytes(body[at:at + 2], "big")
    at += 2
    extensions = {}
    while at < end:
        kind = int.from_bytes(body[at:at + 2], "big")
        size = int.from_bytes(body[at + 2:at + 4], "big")
        extensions[kind] = body[at + 4:at + 4 + size]
        at += 4 + size
    return suites, extensions


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.gateway_identity = Identity(cls.directory.name, "gateway")
        cls.other_identity = Identity(cls.directory.name, "other")

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.state = tempfile.mkdtemp(dir=self.directory.name) + "/state"
        info = self.info()
        der = bytes.fromhex(info["certificate"])
        self.device_cert = ssl.DER_cert_to_PEM_cert(der)
        path = os.path.join(self.directory.name, "device.der")
        with open(path, "wb") as out:
            out.write(der)
        public = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", path, "-noout",
                                 "-pubkey"], check=True, capture_output=True, text=True).stdout
        self.device_spki = base64.b64decode("".join(public.split("\n")[1:-2]))
        self.gateways = []

    def tearDown(self):
        for gateway in self.gateways:
            gateway.stop()

    def gateway(self, identity=None, trust_device=True, **options):
        gateway = Gateway(identity or self.gateway_identity,
                          self.device_cert if trust_device else None, **options)
        self.gateways.append(gateway)
        return gateway

    def device(self, gateway, *args, data=b"", key=None, timeout=60):
        command = [BINARY, "--state", self.state]
        if gateway:
            command += ["--gateway", gateway.address]
        if key:
            command += ["--gateway-key", key]
        return subprocess.run(command + list(args), input=data, capture_output=True,
                              timeout=timeout)

    def info(self):
        result = subprocess.run([BINARY, "--state", self.state, "info"], check=True,
                                capture_output=True, text=True, timeout=30)
        return dict(line.split("=", 1) for line in result.stdout.splitlines())

    def provision(self, identity=None):
        path = os.path.join(self.directory.name, "provisioned.der")
        with open(path, "wb") as out:
            out.write((identity or self.gateway_identity).spki)
        return path

    def enroll(self):
        result = subprocess.run([BINARY, "--state", self.state, "--gateway-key",
                                 self.provision(), "info"], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


class Enrollment(Base):
    def test_offers_only_what_the_spec_allows(self):
        gateway = self.gateway()
        gateway.handlers.append(answer(b"\x01"))
        self.device(gateway, "claim", "--once")
        suites, extensions = client_hello(gateway.hellos[0])
        # 00ff is not a suite: mbedTLS always adds the renegotiation marker.
        self.assertEqual(suites, bytes.fromhex("130100ff"))
        self.assertEqual(extensions[43], bytes.fromhex("020304"))  # TLS 1.3 only
        self.assertEqual(extensions[10], bytes.fromhex("0002001d"))  # x25519
        self.assertEqual(extensions[13], bytes.fromhex("00020403"))  # ecdsa_secp256r1_sha256
        self.assertEqual(extensions[16][3:], ALPN.encode())
        # no SNI, tickets, PSK, early data or certificate compression
        for absent in (0, 27, 35, 41, 42, 45):
            self.assertNotIn(absent, extensions)

    def test_claim_pending_then_approved(self):
        gateway = self.gateway()
        gateway.handlers += [answer(b"\x01"), answer(b"\x01"), answer(b"\x00")]
        started = time.monotonic()
        result = self.device(gateway, "claim")
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = "code=%s fingerprint=%s status=" % (
            code(self.device_spki, self.gateway_identity.spki), code(self.device_spki))
        self.assertEqual(result.stdout.decode().splitlines(),
                         [expected + "pending", expected + "pending", expected + "approved"])
        self.assertGreaterEqual(elapsed, 10, "claims closer than 5 seconds apart")
        self.assertEqual([entry for entry in gateway.log if entry != "handshake"],
                         [(1, 3)] * 3)
        self.assertEqual(self.info()["gateway"], code(self.gateway_identity.spki))
        self.assertEqual(stat.S_IMODE(os.stat(self.state).st_mode), 0o700)
        for name in ("device.key", "gateway.spki"):
            self.assertEqual(stat.S_IMODE(os.stat(self.state + "/" + name).st_mode), 0o600)

    def test_claim_once_exit_codes(self):
        gateway = self.gateway()
        gateway.handlers += [answer(b"\x03"), answer(b"\x01"), answer(b"\x00")]
        self.assertEqual(self.device(gateway, "claim", "--once").returncode, 11)
        self.assertEqual(self.device(gateway, "claim", "--once").returncode, 10)
        self.assertEqual(self.device(gateway, "claim", "--once").returncode, 0)

    def test_first_gateway_stays_pinned(self):
        first = self.gateway()
        first.handlers.append(answer(b"\x01"))
        self.assertEqual(self.device(first, "claim", "--once").returncode, 10)
        other = self.gateway(identity=self.other_identity)
        self.assertEqual(self.device(other, "claim", "--once").returncode, 4)
        self.assertEqual(self.info()["gateway"], code(self.gateway_identity.spki))

    def test_oversized_claim_answer(self):
        gateway = self.gateway()
        gateway.handlers.append(answer(b"\x01\x00"))
        self.assertEqual(self.device(gateway, "claim", "--once").returncode, 5)

    def test_claim_mode_closed(self):
        gateway = self.gateway(trust_device=False)
        result = self.device(gateway, "claim", "--once")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertNotIn("handshake", gateway.log)

    def test_not_enrolled(self):
        gateway = self.gateway()
        self.assertEqual(self.device(gateway, "dial", "nas", "22").returncode, 6)
        self.assertEqual(self.device(gateway, "accept", "22", "--once").returncode, 6)
        self.assertEqual(gateway.hellos, [])

    def test_provisioned_key(self):
        gateway = self.gateway()
        gateway.handlers.append(answer(b"\x00hi"))
        result = self.device(gateway, "dial", "nas", "22", key=self.provision())
        self.assertEqual((result.returncode, result.stdout), (0, b"hi"), result.stderr)
        other = self.device(gateway, "info", key=self.provision(self.other_identity))
        self.assertEqual(other.returncode, 1)
        self.assertIn(b"another gateway key", other.stderr)


class Streams(Base):
    def setUp(self):
        super().setUp()
        self.enroll()

    def test_dial_both_ways_and_half_close(self):
        gateway = self.gateway()
        gateway.handlers.append(echo(b"\x00"))
        data = os.urandom(3 * 1024 * 1024)
        result = self.device(gateway, "dial", "nas.example", "8080", data=data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, data + b"|after half close")
        self.assertIn((1, 1, 8080, "nas.example"), gateway.log)
        self.assertIn(("half-closed", len(data)), gateway.log)

    def test_dial_refused(self):
        gateway = self.gateway()
        for status, expected in ((1, 21), (2, 22), (3, 23), (4, 24), (99, 24)):
            gateway.handlers.append(answer(bytes([status])))
            result = self.device(gateway, "dial", "nas", "22")
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_accept(self):
        gateway = self.gateway()
        gateway.handlers.append(answer(b"\x00\x03pc1hello"))
        # The device echoes until the gateway's close_notify, then closes too.
        result = self.device(gateway, "accept", "22", "--once")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"peer=pc1\n")
        self.assertIn((1, 2, 22), gateway.log)

    def test_accept_echo(self):
        gateway = self.gateway()
        received = []
        data = os.urandom(100000)

        def handler(gateway, connection):
            connection.request()
            connection.send(b"\x00\x03pc1")
            sender = bytes(data)
            back = b""
            # One record at a time, so neither side can fill the other's buffers.
            while sender:
                connection.send(sender[:4096])
                size = len(sender[:4096])
                back += connection.recv_exact(size)
                sender = sender[size:]
            connection.close_notify()
            received.append(back)
            received.append(connection.recv())

        gateway.handlers.append(handler)
        result = self.device(gateway, "accept", "22", "--once")
        self.assertEqual(result.returncode, 0, result.stderr)
        gateway.stop()
        self.gateways.remove(gateway)
        self.assertEqual(received, [data, b""], gateway.errors)

    def test_accept_unpublished(self):
        gateway = self.gateway()
        gateway.handlers.append(answer(b"\x02"))
        self.assertEqual(self.device(gateway, "accept", "23").returncode, 22)

    def test_truncated(self):
        gateway = self.gateway()

        def cut(data):
            def handler(gateway, connection):
                connection.request()
                connection.send(data)
                connection.sock.shutdown(socket.SHUT_WR)
                time.sleep(0.5)

            return handler

        gateway.handlers += [cut(b"\x00half"), cut(b""), cut(b"\x00\x09pc")]
        result = self.device(gateway, "dial", "nas", "22")
        self.assertEqual((result.returncode, result.stdout), (2, b"half"), result.stderr)
        self.assertEqual(self.device(gateway, "dial", "nas", "22").returncode, 3)
        self.assertEqual(self.device(gateway, "accept", "22", "--once").returncode, 3)

    def test_socket_failure_after_the_gateway_finished(self):
        gateway = self.gateway()

        def handler(gateway, connection):
            connection.request()
            connection.send(b"\x00hi")
            connection.close_notify()
            time.sleep(0.5)
            connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            connection.sock.close()  # a reset

        gateway.handlers.append(handler)
        # Standard input stays open, so only the socket can end the program.
        process = subprocess.Popen([BINARY, "--state", self.state, "--gateway", gateway.address,
                                    "dial", "nas", "22"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.assertEqual(process.wait(10), 2)
            self.assertEqual(process.stdout.read(), b"hi")
        finally:
            process.kill()
            process.communicate()

    def test_oversized_record(self):
        gateway = self.gateway()

        def handler(gateway, connection):
            connection.request()
            connection.tls.write(b"\x00" + b"x" * 16000)  # one record
            connection.flush()
            time.sleep(0.5)

        gateway.handlers.append(handler)
        result = self.device(gateway, "dial", "nas", "22")
        self.assertEqual((result.returncode, result.stdout), (3, b""), result.stderr)

    def test_session_tickets_are_never_used(self):
        def tickets(context):
            context.num_tickets = 2

        gateway = self.gateway(configure=tickets)
        gateway.handlers += [answer(b"\x00hi"), answer(b"\x00hi")]
        for _ in range(2):
            result = self.device(gateway, "dial", "nas", "22")
            self.assertEqual((result.returncode, result.stdout), (0, b"hi"), result.stderr)
        for hello in gateway.hellos:
            extensions = client_hello(hello)[1]
            self.assertNotIn(35, extensions)  # session_ticket
            self.assertNotIn(41, extensions)  # pre_shared_key


class WrongGateway(Base):
    def setUp(self):
        super().setUp()
        self.enroll()

    def refused(self, status, **options):
        gateway = self.gateway(**options)
        gateway.handlers.append(answer(b"\x00hi"))
        result = self.device(gateway, "dial", "nas", "22")
        self.assertEqual((result.returncode, result.stdout), (status, b""), result.stderr)
        gateway.stop()
        self.gateways.remove(gateway)
        # nothing but possibly a finished handshake: never a request
        self.assertFalse([entry for entry in gateway.log if entry != "handshake"])
        return gateway

    def test_different_key(self):
        gateway = self.refused(4, identity=self.other_identity)
        # the handshake stopped at the gateway's certificate
        self.assertNotIn("handshake", gateway.log)
        self.assertTrue(gateway.errors)

    def test_tls12_only(self):
        def old(context):
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2

        self.assertNotIn("handshake", self.refused(3, configure=old).log)

    def test_other_group(self):
        def curve(context):
            context.set_ecdh_curve("secp384r1")

        self.assertNotIn("handshake", self.refused(3, configure=curve).log)

    def test_other_key_types(self):
        for name, algorithm in (("p384", ("ec", "ec_paramgen_curve:secp384r1")),
                                ("rsa", ("rsa:2048", None)), ("ed", ("ed25519", None))):
            identity = Identity(self.directory.name, name, algorithm)
            gateway = self.gateway(identity=identity)
            result = self.device(gateway, "dial", "nas", "22")
            self.assertIn(result.returncode, (3, 4), name)
            gateway.stop()
            self.gateways.remove(gateway)
            self.assertNotIn("handshake", gateway.log)

    def test_no_alpn(self):
        self.refused(3, alpn=None)

    def test_other_suite(self):
        port = free_port()
        server = subprocess.Popen(
            ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-tls1_3",
             "-cert", self.gateway_identity.cert, "-key", self.gateway_identity.key,
             "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-alpn", ALPN],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            self.assertTrue(server.stdout.readline())  # it is listening

            class Address:
                address = "127.0.0.1:%d" % port

            while b"ACCEPT" not in server.stdout.readline():
                pass
            result = self.device(Address, "dial", "nas", "22")
            self.assertEqual(result.returncode, 3, result.stderr)
        finally:
            server.kill()
            server.communicate()


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


class Measure(Base):
    def test_measure(self):
        self.enroll()
        gateway = self.gateway()
        data = os.urandom(16384)

        def accept(gateway, connection):
            connection.request()
            connection.send(b"\x00\x03pc1" + data[:4091])
            connection.close_notify()
            try:
                connection.recv()
            except (OSError, ssl.SSLError):
                pass

        for operation, handler in (("claim", answer(b"\x01")), ("dial", echo(b"\x00")),
                                   ("accept", accept)):
            gateway.handlers.append(handler)
            result = subprocess.run([MEASURE, self.state, gateway.address.split(":")[1],
                                     operation], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            print(result.stdout, end="", flush=True)


if __name__ == "__main__":
    if "--measure" in sys.argv:
        at = sys.argv.index("--measure")
        MEASURE = os.path.abspath(sys.argv[at + 1])
        del sys.argv[at:at + 2]
    BINARY = os.path.abspath(sys.argv.pop(1))
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for case in ((Measure,) if MEASURE else (Enrollment, Streams, WrongGateway)):
        suite.addTests(loader.loadTestsFromTestCase(case))
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
