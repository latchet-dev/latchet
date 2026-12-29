/*
 * The device as a Linux program, for trying the library and testing a gateway.
 *
 *   device --gateway HOST:PORT --state DIR [--gateway-key FILE] claim [--once]
 *   device --gateway HOST:PORT --state DIR dial NAME PORT
 *   device --gateway HOST:PORT --state DIR accept PORT [--once]
 *   device --state DIR info
 *
 * Exit status: 0 done, 1 local error or usage, 2 no connection or timeout,
 * 3 TLS failed or refused, 4 wrong gateway, 5 unexpected answer, 6 not
 * enrolled, 10 claim pending, 11 pending list full, 21 denied, 22 port not
 * published, 23 unreachable, 24 unsupported.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "latchet_mcu.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <psa/crypto.h>

/* A peer can leave its stream idle, and it holds one of the two sessions. */
#define IDLE_TIMEOUT_MS 300000u

static const char *state_dir;

static int fill_random(void *ctx, unsigned char *buf, size_t len)
{
    (void) ctx;
    while (len > 0) {
        ssize_t n = getrandom(buf, len, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += n;
        len -= (size_t) n;
    }
    return 0;
}

#if defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t output_size,
                                             size_t *output_length)
{
    (void) context;
    if (fill_random(NULL, output, output_size) != 0) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    *output_length = output_size;
    return PSA_SUCCESS;
}
#endif

static uint32_t now_ms(void *ctx)
{
    struct timespec ts;

    (void) ctx;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t) ((uint64_t) ts.tv_sec * 1000u + (uint64_t) ts.tv_nsec / 1000000u);
}

static int state_path(char *out, size_t size, const char *name)
{
    int n = snprintf(out, size, "%s/%s", state_dir, name);

    return n < 0 || (size_t) n >= size ? -1 : 0;
}

/* 0: read exactly len bytes, 1: no such file, -1: anything else. */
static int read_exact_file(const char *path, uint8_t *out, size_t len)
{
    uint8_t extra;
    size_t done = 0;
    int fd = open(path, O_RDONLY);

    if (fd < 0) {
        return errno == ENOENT ? 1 : -1;
    }
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);

        if (n <= 0) {
            break;
        }
        done += (size_t) n;
    }
    if (done != len || read(fd, &extra, 1) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

/* Writes a new owner-only file and renames it into place. */
static int write_state(const char *name, const uint8_t *data, size_t len)
{
    char path[4096], tmp[4096];
    int fd, ok;

    if (state_path(path, sizeof(path), name) != 0 ||
        state_path(tmp, sizeof(tmp), ".new") != 0) {
        return -1;
    }
    unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return -1;
    }
    ok = write(fd, data, len) == (ssize_t) len && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    return ok && rename(tmp, path) == 0 ? 0 : -1;
}

static int save_gateway_key(void *ctx, const uint8_t spki[LATCHET_MCU_SPKI_LEN])
{
    (void) ctx;
    return write_state("gateway.spki", spki, LATCHET_MCU_SPKI_LEN);
}

static int load_device(latchet_mcu_device *device, const char *provisioned)
{
    const latchet_mcu_platform platform = {NULL, fill_random, now_ms, save_gateway_key};
    uint8_t key[LATCHET_MCU_KEY_LEN], pin[LATCHET_MCU_SPKI_LEN], given[LATCHET_MCU_SPKI_LEN];
    char path[4096];
    latchet_mcu_error error;
    int have_key, have_pin;

    if (mkdir(state_dir, 0700) != 0 && errno != EEXIST) {
        perror("error: state directory");
        return -1;
    }
    if (state_path(path, sizeof(path), "device.key") != 0) {
        return -1;
    }
    have_key = read_exact_file(path, key, sizeof(key));
    if (have_key == 1) {
        if (psa_crypto_init() != PSA_SUCCESS ||
            latchet_mcu_key_create(&platform, key) != LATCHET_MCU_OK ||
            write_state("device.key", key, sizeof(key)) != 0) {
            fprintf(stderr, "error: cannot create the device key\n");
            return -1;
        }
    } else if (have_key != 0) {
        fprintf(stderr, "error: cannot read %s\n", path);
        return -1;
    }
    if (state_path(path, sizeof(path), "gateway.spki") != 0) {
        return -1;
    }
    have_pin = read_exact_file(path, pin, sizeof(pin));
    if (have_pin < 0) {
        fprintf(stderr, "error: cannot read %s\n", path);
        return -1;
    }
    if (provisioned != NULL) {
        if (read_exact_file(provisioned, given, sizeof(given)) != 0) {
            fprintf(stderr, "error: %s is not a %d-byte public key in DER\n", provisioned,
                    LATCHET_MCU_SPKI_LEN);
            return -1;
        }
        if (have_pin == 0 && memcmp(pin, given, sizeof(pin)) != 0) {
            fprintf(stderr, "error: another gateway key is already pinned in %s\n", state_dir);
            return -1;
        }
        if (have_pin == 1) {
            if (save_gateway_key(NULL, given) != 0) {
                fprintf(stderr, "error: cannot save the gateway key\n");
                return -1;
            }
            memcpy(pin, given, sizeof(pin));
            have_pin = 0;
        }
    }
    error = latchet_mcu_device_init(device, &platform, key, have_pin == 0 ? pin : NULL);
    memset(key, 0, sizeof(key));
    if (error != LATCHET_MCU_OK) {
        fprintf(stderr, "error: %s\n", latchet_mcu_strerror(error));
        return -1;
    }
    return 0;
}

static int wait_fd(int fd, short events, uint32_t timeout_ms)
{
    struct pollfd p = {fd, events, 0};
    int ms = timeout_ms > 2000000000u ? -1 : (int) timeout_ms;
    int n;

    do {
        n = poll(&p, 1, ms);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int socket_send(void *ctx, const uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    int fd = *(int *) ctx;
    ssize_t n;

    if (wait_fd(fd, POLLOUT, timeout_ms) == 0) {
        return LATCHET_MCU_IO_AGAIN;
    }
    n = send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n < 0) {
        return errno == EAGAIN || errno == EINTR ? LATCHET_MCU_IO_AGAIN : LATCHET_MCU_IO_ERROR;
    }
    return (int) n;
}

static int socket_recv(void *ctx, uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    int fd = *(int *) ctx;
    ssize_t n;

    if (wait_fd(fd, POLLIN, timeout_ms) == 0) {
        return LATCHET_MCU_IO_AGAIN;
    }
    n = recv(fd, buf, len, MSG_DONTWAIT);
    if (n < 0) {
        return errno == EAGAIN || errno == EINTR ? LATCHET_MCU_IO_AGAIN : LATCHET_MCU_IO_ERROR;
    }
    return (int) n;
}

static int connect_gateway(const char *address)
{
    struct addrinfo hints, *list, *a;
    char host[256];
    const char *colon = strrchr(address, ':');
    size_t len;
    int fd = -1;

    if (colon == NULL || colon == address || (size_t) (colon - address) >= sizeof(host)) {
        return -1;
    }
    len = (size_t) (colon - address);
    if (address[0] == '[' && address[len - 1] == ']' && len > 2) {
        address++;
        len -= 2;
    }
    memcpy(host, address, len);
    host[len] = '\0';
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &list) != 0) {
        return -1;
    }
    for (a = list; a != NULL; a = a->ai_next) {
        int on = 1, idle = 60, every = 10, probes = 3;

        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) {
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof(every));
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes));
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

static int exit_status(latchet_mcu_error error)
{
    switch (error) {
    case LATCHET_MCU_OK:
        return 0;
    case LATCHET_MCU_ERR_IO:
    case LATCHET_MCU_ERR_TIMEOUT:
    case LATCHET_MCU_ERR_TRUNCATED:
        return 2;
    case LATCHET_MCU_ERR_TLS:
    case LATCHET_MCU_ERR_ALPN:
    case LATCHET_MCU_ERR_REFUSED:
    case LATCHET_MCU_ERR_CLOSED:
        return 3;
    case LATCHET_MCU_ERR_GATEWAY_KEY:
        return 4;
    case LATCHET_MCU_ERR_PROTOCOL:
        return 5;
    case LATCHET_MCU_ERR_NOT_ENROLLED:
        return 6;
    case LATCHET_MCU_ERR_DENIED:
        return 21;
    case LATCHET_MCU_ERR_NOT_PUBLISHED:
        return 22;
    case LATCHET_MCU_ERR_UNREACHABLE:
        return 23;
    case LATCHET_MCU_ERR_UNSUPPORTED:
        return 24;
    default:
        return 1;
    }
}

static int fail(latchet_mcu_error error)
{
    fprintf(stderr, "error: %s\n", latchet_mcu_strerror(error));
    return exit_status(error);
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        buf += n;
        len -= (size_t) n;
    }
    return 0;
}

/*
 * Moves bytes both ways: from `in` to the session and from the session to
 * `out`. With in < 0 it echoes what it receives. Sending never blocks, so a
 * gateway that waits for the device to read cannot stall both.
 */
static latchet_mcu_error relay(latchet_mcu_session *session, int sock, int in, int out)
{
    uint8_t up[4096], down[4096];
    size_t up_len = 0, n;
    int echo = in < 0;
    int in_done = 0, finished = 0, down_done = 0;
    uint32_t active = now_ms(NULL);
    latchet_mcu_error error;

    while (!finished || !down_done) {
        struct pollfd fds[2];
        int want_down = !down_done && !(echo && up_len > 0);
        int ready = want_down && latchet_mcu_buffered(session);
        int wait = -1;

        fds[0].fd = sock;
        fds[0].events = (short) ((want_down ? POLLIN : 0) | (up_len > 0 ? POLLOUT : 0));
        fds[1].fd = !echo && !in_done && up_len == 0 ? in : -1;
        fds[1].events = POLLIN;
        fds[0].revents = fds[1].revents = 0;
        /* Only an accepted stream, which is echoed, is ended for idling. */
        if (echo) {
            uint32_t idle = now_ms(NULL) - active;

            if (idle >= IDLE_TIMEOUT_MS) {
                return LATCHET_MCU_ERR_TIMEOUT;
            }
            wait = (int) (IDLE_TIMEOUT_MS - idle);
        }
        if (poll(fds, 2, ready ? 0 : wait) < 0 && errno != EINTR) {
            return LATCHET_MCU_ERR_IO;
        }
        /* With nothing left to read or send, no call would report this. */
        if (down_done && (fds[0].revents & (POLLERR | POLLHUP))) {
            return LATCHET_MCU_ERR_IO;
        }
        if (want_down && (ready || (fds[0].revents & (POLLIN | POLLHUP | POLLERR)))) {
            error = latchet_mcu_read(session, down, sizeof(down), &n, 0);
            if (error == LATCHET_MCU_END) {
                down_done = 1;
            } else if (error == LATCHET_MCU_OK) {
                active = now_ms(NULL);
                if (echo) {
                    memcpy(up, down, n);
                    up_len = n;
                } else if (write_all(out, down, n) != 0) {
                    return LATCHET_MCU_ERR_IO;
                }
            } else if (error != LATCHET_MCU_AGAIN) {
                return error;
            }
        }
        if (fds[1].revents != 0) {
            ssize_t got = read(in, up, sizeof(up));

            if (got > 0) {
                up_len = (size_t) got;
            } else {
                in_done = 1;
            }
        }
        if (up_len > 0) {
            error = latchet_mcu_write(session, up, up_len, &n, 0);
            if (error == LATCHET_MCU_OK) {
                active = now_ms(NULL);
                memmove(up, up + n, up_len - n);
                up_len -= n;
            } else if (error != LATCHET_MCU_AGAIN) {
                return error;
            }
        }
        if (!finished && up_len == 0 && (echo ? down_done : in_done)) {
            error = latchet_mcu_shutdown(session, LATCHET_MCU_HANDSHAKE_TIMEOUT_MS);
            if (error != LATCHET_MCU_OK) {
                return error;
            }
            finished = 1;
        }
    }
    return LATCHET_MCU_OK;
}

static int parse_port(const char *text, uint16_t *out)
{
    char *end;
    long value = strtol(text, &end, 10);

    if (*text == '\0' || *end != '\0' || value < 1 || value > 65535) {
        return -1;
    }
    *out = (uint16_t) value;
    return 0;
}

static int usage(void)
{
    fprintf(stderr, "usage: device [--gateway HOST:PORT] --state DIR [--gateway-key FILE]\n"
                    "              claim [--once] | dial NAME PORT | accept PORT [--once] | info\n");
    return 1;
}

static int info(const latchet_mcu_device *device)
{
    char text[LATCHET_MCU_CODE_SIZE];
    size_t i;

    latchet_mcu_fingerprint(device->spki, text);
    printf("fingerprint=%s\n", text);
    if (device->has_gateway) {
        latchet_mcu_fingerprint(device->gateway, text);
        printf("gateway=%s\n", text);
        latchet_mcu_claim_code(device->spki, device->gateway, text);
        printf("code=%s\n", text);
    } else {
        printf("gateway=none\n");
    }
    printf("certificate=");
    for (i = 0; i < device->cert_len; i++) {
        printf("%02x", device->cert[i]);
    }
    printf("\n");
    return 0;
}

int main(int argc, char **argv)
{
    static latchet_mcu_device device;
    static latchet_mcu_session session;
    const char *gateway = NULL, *provisioned = NULL, *command;
    latchet_mcu_io io;
    latchet_mcu_error error;
    uint16_t port = 0;
    int i = 1, once = 0, fd = -1;

    signal(SIGPIPE, SIG_IGN);
    while (i + 1 < argc && strncmp(argv[i], "--", 2) == 0) {
        if (strcmp(argv[i], "--gateway") == 0) {
            gateway = argv[i + 1];
        } else if (strcmp(argv[i], "--state") == 0) {
            state_dir = argv[i + 1];
        } else if (strcmp(argv[i], "--gateway-key") == 0) {
            provisioned = argv[i + 1];
        } else {
            return usage();
        }
        i += 2;
    }
    if (i >= argc || state_dir == NULL) {
        return usage();
    }
    command = argv[i++];
    if (argc > i && strcmp(argv[argc - 1], "--once") == 0) {
        once = 1;
        argc--;
    }
    if (!((strcmp(command, "info") == 0 && argc == i && !once) ||
          (strcmp(command, "claim") == 0 && argc == i && gateway != NULL) ||
          (strcmp(command, "dial") == 0 && argc == i + 2 && !once && gateway != NULL &&
           parse_port(argv[i + 1], &port) == 0) ||
          (strcmp(command, "accept") == 0 && argc == i + 1 && gateway != NULL &&
           parse_port(argv[i], &port) == 0))) {
        return usage();
    }
    if (load_device(&device, provisioned) != 0) {
        return 1;
    }
    if (strcmp(command, "info") == 0) {
        return info(&device);
    }
    io.ctx = &fd;
    io.send = socket_send;
    io.recv = socket_recv;

    for (;;) {
        if (strcmp(command, "claim") != 0 && !device.has_gateway) {
            return fail(LATCHET_MCU_ERR_NOT_ENROLLED);
        }
        fd = connect_gateway(gateway);
        if (fd < 0) {
            error = LATCHET_MCU_ERR_IO;
        } else if (strcmp(command, "claim") == 0) {
            latchet_mcu_claim_result result;

            error = latchet_mcu_claim(&session, &device, &io, &result);
            if (error == LATCHET_MCU_OK) {
                const char *status = result.status == LATCHET_MCU_CLAIM_APPROVED  ? "approved"
                                     : result.status == LATCHET_MCU_CLAIM_PENDING ? "pending"
                                                                                  : "list-full";

                printf("code=%s fingerprint=%s status=%s\n", result.code, result.fingerprint,
                       status);
                fflush(stdout);
                if (result.status == LATCHET_MCU_CLAIM_APPROVED) {
                    close(fd);
                    return 0;
                }
                if (once) {
                    close(fd);
                    return result.status == LATCHET_MCU_CLAIM_PENDING ? 10 : 11;
                }
            }
        } else if (strcmp(command, "dial") == 0) {
            error = latchet_mcu_dial(&session, &device, &io, argv[i], port);
            if (error == LATCHET_MCU_OK) {
                error = relay(&session, fd, STDIN_FILENO, STDOUT_FILENO);
                latchet_mcu_close(&session);
            }
        } else {
            char peer[LATCHET_MCU_NAME_SIZE];

            error = latchet_mcu_accept(&session, &device, &io, port);
            if (error == LATCHET_MCU_OK) {
                error = latchet_mcu_accept_wait(&session, peer, LATCHET_MCU_FOREVER);
            }
            if (error == LATCHET_MCU_OK) {
                fprintf(stderr, "peer=%s\n", peer);
                error = relay(&session, fd, -1, -1);
                latchet_mcu_close(&session);
            }
        }
        if (fd >= 0) {
            close(fd);
        }

        if (strcmp(command, "dial") == 0 || once) {
            return error == LATCHET_MCU_OK ? 0 : fail(error);
        }
        if (error != LATCHET_MCU_OK) {
            /* Retrying cannot fix a wrong gateway or an unpublished port. */
            if (error == LATCHET_MCU_ERR_GATEWAY_KEY ||
                error == LATCHET_MCU_ERR_NOT_PUBLISHED || error == LATCHET_MCU_ERR_NOT_ENROLLED) {
                return fail(error);
            }
            fail(error);
        }
        if (strcmp(command, "claim") == 0 || error != LATCHET_MCU_OK) {
            poll(NULL, 0, (int) LATCHET_MCU_CLAIM_INTERVAL_MS);
        }
    }
}
