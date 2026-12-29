# MCU gateway device client

A small C client that lets a microcontroller join a private network through an
MCU gateway. The device speaks plain TLS 1.3 to the gateway on its local
network. The protocol is in
[docs/spec/mcu-gateway.md](../../docs/spec/mcu-gateway.md).

It has been built and tested on Linux only. It has not run on a board.

| File | What it is |
|---|---|
| `latchet_mcu.h`, `latchet_mcu.c` | the client; copy these two into your firmware |
| `mcu_mbedtls_config.h` | the smallest mbedTLS 3.6 configuration it works with |
| `main_posix.c` | the device as a Linux program |
| `tests/` | unit tests, a stand-in gateway for end-to-end tests, measurements |

## Try it on Linux

You need a C compiler, `make`, `curl`, Python 3.9 or newer and `openssl`.

```sh
./fetch-mbedtls.sh build/mbedtls
make MBEDTLS_DIR=build/mbedtls/mbedtls-3.6.8 test
```

`fetch-mbedtls.sh` downloads one pinned mbedTLS release and checks its SHA-256.
`make test-sanitize` runs the same tests with the address and undefined behavior
sanitizers. The `Dockerfile` does the same build in a container:

```sh
docker build -t latchet-mcu-device .
docker run --rm latchet-mcu-device make test
```

The program:

```sh
build/device --gateway HOST:PORT --state DIR claim
build/device --gateway HOST:PORT --state DIR dial NAME PORT
build/device --gateway HOST:PORT --state DIR accept PORT
build/device --state DIR info
```

- `claim` asks every 5 seconds until a person approves the device. It prints the
  claim code each time. With `--once` it asks once.
- `dial` connects standard input and output to a node or service.
- `accept` waits for connections to a published port and echoes them. With
  `--once` it serves one. It ends a connection that carries nothing for 5
  minutes.
- `info` prints the device's fingerprint and the pinned gateway.
- `--gateway-key FILE` pins the gateway key before first contact. The file holds
  the gateway's public key as a DER SubjectPublicKeyInfo of 91 bytes.

The key and the pinned gateway key are files in `DIR` that only their owner can
read.

| Exit status | Meaning |
|---|---|
| 0 | done, or approved |
| 1 | wrong usage or local error |
| 2 | no connection, timeout or a stream that was cut |
| 3 | the TLS session failed or the gateway refused |
| 4 | not the pinned gateway |
| 5 | the gateway sent an unexpected answer |
| 6 | not enrolled |
| 10, 11 | `claim --once`: pending, pending list full |
| 21 to 24 | stream refused: policy, port not published, target unreachable, unsupported |

## Use it in firmware

```c
latchet_mcu_platform platform = {ctx, my_random, my_now_ms, my_save_gateway_key};
latchet_mcu_device device;      /* one for the whole program */
latchet_mcu_session session;    /* one for each open stream, at most 2 */
latchet_mcu_io io = {&sock, my_send, my_recv};

/* key: 32 bytes from protected storage, made once by latchet_mcu_key_create.
 * pin: the 91-byte gateway key from protected storage, or NULL. */
latchet_mcu_device_init(&device, &platform, key, pin);

/* connect the TCP socket, then */
if (latchet_mcu_dial(&session, &device, &io, "nas", 8080) == LATCHET_MCU_OK) {
    /* latchet_mcu_write, latchet_mcu_read, latchet_mcu_shutdown */
    latchet_mcu_close(&session);
}
```

`latchet_mcu_claim` and `latchet_mcu_accept` work the same way. The header
describes each call. Every call takes or implies a timeout, so one thread can
serve a session: give `latchet_mcu_read` and `latchet_mcu_accept_wait` a timeout
of 0 to poll.

## What a port has to supply

| Need | Where |
|---|---|
| A connected TCP socket: `send` and `recv` that wait at most a given time | `latchet_mcu_io` |
| A hardware random number generator, or a secure one seeded from it | `platform.random`, and mbedTLS's own generator |
| A millisecond clock that does not jump | `platform.now_ms` |
| Protected storage for the 32-byte device key and the 91-byte gateway key | your code and `platform.save_gateway_key` |
| A way to show the claim code, or a provisioned gateway key | your code |
| mbedTLS 3.6 | see below |

- mbedTLS draws the random numbers of the handshake from its own generator. With
  `mcu_mbedtls_config.h`, define `mbedtls_psa_external_get_random` over the same
  hardware source, as `main_posix.c` does.
- Keep `MBEDTLS_SSL_IN_CONTENT_LEN` at 4096 or more.
- Turn on TCP keepalive. Without it an `accept` session can outlive a gateway
  that lost power.
- If your mbedTLS uses threads, set up its threading layer. The library has no
  global state of its own. Do not use one session from two threads.
- The key is a plain 32-byte value. A secure element that never gives its key
  out needs changes to `latchet_mcu.c`.

### First contact

A device that was not given the gateway key saves the key of the first gateway
that completes a handshake, before the gateway learns the device's key. From
then on it talks to that gateway only, also when the gateway refuses it because
claim mode is closed. To move it, erase both the saved gateway key and the
device key, so that it starts again as a new device.

It cannot tell whether a person really approved it. Give devices the gateway key
when you flash them if the network they enroll on is not yours alone.

A certificate that restricts its own key usage, or that has an unknown critical
extension, is refused by mbedTLS even when the key is right.

## Size

Measured with mbedTLS 3.6.8 and `mcu_mbedtls_config.h`, GCC 12.2 `-Os`, on
x86-64 Linux. A 32-bit microcontroller will differ; it has not been measured.

Flash, from `make size`, which links what one device program needs without the C
library:

| | code and constants | initialized data | zeroed RAM |
|---|---|---|---|
| client and mbedTLS | 135.7 KB | 3.2 KB | 1.9 KB |
| of which `latchet_mcu.o` | 7.7 KB | 16 B | 0 |

RAM for one session, from `make measure`:

| | claim | dial, 16 KiB each way | accept |
|---|---|---|---|
| Peak heap | 16.3 KB | 16.3 KB | 16.3 KB |
| Peak stack | 3416 B | 3704 B | 3432 B |

In addition the caller holds `latchet_mcu_device` (776 B) and one
`latchet_mcu_session` (2512 B) for each session. `latchet_mcu_device_init` uses
1626 B of heap and returns it. Two sessions at once need about twice the heap;
that was not measured.

Heap is the largest total that mbedTLS held, counted by replacing its `calloc`
and `free`, without the allocator's own overhead. Stack is how deep a thread
wrote into a stack filled with a pattern, less what an idle thread writes. Both
are in `tests/measure.c`. Socket buffers and your own buffers are not included.

## ESP-IDF

Nothing here has been built with ESP-IDF. This is what maps to what.

| The library needs | In ESP-IDF |
|---|---|
| `send`, `recv` with a timeout | lwIP sockets with `select`, or `SO_SNDTIMEO` and `SO_RCVTIMEO` |
| `platform.random` | `esp_fill_random`; see its documentation for when it is truly random |
| `platform.now_ms` | `esp_timer_get_time() / 1000` |
| protected storage | NVS with NVS encryption and flash encryption |
| mbedTLS | the `mbedtls` component, configured in menuconfig |
| claim code | the console or your display |

- ESP-IDF keeps its own mbedTLS configuration; do not use
  `mcu_mbedtls_config.h`. Turn on what that file turns on: TLS 1.3 with ephemeral
  key exchange, HKDF, ALPN, x25519, P-256, deterministic ECDSA, keeping the peer
  certificate, and X.509 certificate writing.
- ESP-IDF's generator already uses the hardware, so
  `mbedtls_psa_external_get_random` is not needed.
- This is written for the mbedTLS 3.6 API. A release that ships mbedTLS 4 will
  not build it.
- The client also builds and passes its tests against mbedTLS 3.6.8 with its
  default configuration, except that it then accepts records larger than
  4096 bytes.
