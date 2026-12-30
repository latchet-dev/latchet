/*
 * Unit tests. Each network test forks a gateway played by the mbedTLS server
 * on a socket pair, so every byte goes through a real TLS 1.3 session.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "latchet_mcu.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/ecp.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

static int failures, checks;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                    \
    } while (0)
#define CHECK_ERR(expr, want)                                                        \
    do {                                                                             \
        latchet_mcu_error got_ = (expr);                                             \
        checks++;                                                                    \
        if (got_ != (want)) {                                                        \
            failures++;                                                              \
            fprintf(stderr, "%s:%d: %s gave \"%s\", want \"%s\"\n", __FILE__, __LINE__, \
                    #expr, latchet_mcu_strerror(got_), latchet_mcu_strerror(want));  \
        }                                                                            \
    } while (0)

/*
 * Two P-256 keys made with `openssl ecparam -genkey`. The expected values were
 * computed outside this code, from the same DER bytes:
 *   xxd -r -p A.hex | openssl dgst -sha256 -binary | head -c5 | base32
 *   cat A.hex B.hex | xxd -r -p | openssl dgst -sha256 -binary | head -c5 | base32
 */
static const uint8_t known_device[LATCHET_MCU_SPKI_LEN] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xdf, 0x31, 0x30, 0x28, 0xa6,
    0x05, 0xd8, 0x97, 0xf8, 0x4f, 0x26, 0x76, 0xc2, 0xf7, 0xca, 0xc9, 0x70, 0xf1, 0xe0, 0x30, 0x86,
    0x17, 0x93, 0x99, 0xc4, 0x7f, 0xaa, 0x2b, 0x79, 0xa2, 0x7f, 0x43, 0x2d, 0xfc, 0x70, 0x0d, 0x80,
    0x04, 0x35, 0xd7, 0x1c, 0x44, 0xf9, 0xee, 0x9b, 0x2b, 0x86, 0x0f, 0xd1, 0x9a, 0xd5, 0xf5, 0xd7,
    0xbd, 0x2b, 0xb7, 0xc3, 0xe1, 0x0f, 0xb6, 0x9a, 0xc5, 0xf7, 0x10,};
static const uint8_t known_gateway[LATCHET_MCU_SPKI_LEN] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x80, 0xc3, 0xd8, 0x7f, 0x8b,
    0x75, 0x6d, 0x0a, 0x3e, 0x66, 0xdb, 0xff, 0x75, 0x63, 0x43, 0xf2, 0x85, 0x98, 0x6c, 0x97, 0xa3,
    0xc8, 0x1a, 0x24, 0x41, 0x03, 0xf1, 0xee, 0x7f, 0x4c, 0x0a, 0xd6, 0x1a, 0x48, 0x5b, 0xb6, 0x89,
    0x21, 0xb5, 0x7b, 0xad, 0x10, 0x0a, 0xe4, 0x8c, 0x93, 0x0b, 0x28, 0x67, 0xf5, 0x87, 0x72, 0xb3,
    0xec, 0x90, 0xfd, 0x0e, 0x73, 0x1c, 0xf6, 0x8c, 0xc5, 0xef, 0x42,};
#define KNOWN_FINGERPRINT "FYAD-OSP5-PCDE-XYPM"
#define KNOWN_CODE "7A2B-K3QN-XM2O-OSZG"

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t output_size,
                                             size_t *output_length)
{
    (void) context;
    if (getrandom(output, output_size, 0) != (ssize_t) output_size) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    *output_length = output_size;
    return PSA_SUCCESS;
}

static int fill_random(void *ctx, unsigned char *buf, size_t len)
{
    (void) ctx;
    while (len > 0) {
        size_t step = len > 256 ? 256 : len;

        if (getrandom(buf, step, 0) != (ssize_t) step) {
            return -1;
        }
        buf += step;
        len -= step;
    }
    return 0;
}

/* Waiting that finds nothing jumps this clock, so timeouts take no real time. */
static uint32_t skipped_ms;

static uint32_t now_ms(void *ctx)
{
    struct timespec ts;

    (void) ctx;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t) (ts.tv_sec * 1000 + ts.tv_nsec / 1000000) + skipped_ms;
}

static struct {
    int calls;
    int fail;
    uint8_t spki[LATCHET_MCU_SPKI_LEN];
} saved;

static int save_key(void *ctx, const uint8_t spki[LATCHET_MCU_SPKI_LEN])
{
    (void) ctx;
    saved.calls++;
    memcpy(saved.spki, spki, LATCHET_MCU_SPKI_LEN);
    return saved.fail;
}

static const latchet_mcu_platform platform = {NULL, fill_random, now_ms, save_key};

struct client_io {
    int fd;
    size_t max_step; /* bytes per call, 0 for no limit */
    int stutter;     /* report "nothing yet" every other call */
    unsigned calls;
};

static int io_send(void *ctx, const uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    struct client_io *io = ctx;
    ssize_t n;

    (void) timeout_ms;
    if (io->max_step != 0 && len > io->max_step * 7) {
        len = io->max_step * 7;
    }
    if (io->stutter && io->calls++ % 2 == 0) {
        return LATCHET_MCU_IO_AGAIN;
    }
    n = send(io->fd, buf, len, MSG_NOSIGNAL);
    return n < 0 ? LATCHET_MCU_IO_ERROR : (int) n;
}

static int io_recv(void *ctx, uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    struct client_io *io = ctx;
    struct pollfd p = {io->fd, POLLIN, 0};
    ssize_t n;

    if (io->max_step != 0 && len > io->max_step) {
        len = io->max_step;
    }
    if (io->stutter && io->calls++ % 2 == 0) {
        return LATCHET_MCU_IO_AGAIN;
    }
    if (poll(&p, 1, timeout_ms > 500 ? 500 : (int) timeout_ms) == 0) {
        skipped_ms += timeout_ms > 100000 ? 500 : timeout_ms;
        return LATCHET_MCU_IO_AGAIN;
    }
    n = recv(io->fd, buf, len, 0);
    return n < 0 ? LATCHET_MCU_IO_ERROR : (int) n;
}

/* ---- the gateway side ---- */

enum close_style { CLOSE_NOTIFY, CLOSE_TCP, CLOSE_HANG };

struct script {
    const latchet_mcu_device *identity; /* whose certificate to present */
    const latchet_mcu_device *signer;   /* whose key to sign with */
    const uint8_t *client_spki;         /* the only accepted device key, or NULL */
    const char *alpn;                   /* NULL: no ALPN */
    int big_cert;                       /* present an oversized certificate */
    int two_certs;
    size_t request_len;
    const uint8_t *reply;
    size_t reply_len;
    size_t reply_step; /* bytes per record */
    int delay_ms;      /* before the reply */
    int echo;          /* echo until close_notify, then send "bye" */
    enum close_style close;
};

struct report {
    int handshake;
    int client_key_seen;
    size_t request_len;
    uint8_t request[300];
    int client_closed_cleanly;
    size_t echoed;
};

static int server_send(void *ctx, const unsigned char *buf, size_t len)
{
    ssize_t n = send(*(int *) ctx, buf, len, MSG_NOSIGNAL);

    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int) n;
}

static int server_recv(void *ctx, unsigned char *buf, size_t len)
{
    ssize_t n = recv(*(int *) ctx, buf, len, 0);

    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int) n;
}

struct expect_client {
    const uint8_t *spki;
    struct report *report;
};

static int check_client(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    struct expect_client *e = ctx;

    (void) depth;
    e->report->client_key_seen = 1;
    if (e->spki != NULL && crt->pk_raw.len == LATCHET_MCU_SPKI_LEN &&
        memcmp(crt->pk_raw.p, e->spki, LATCHET_MCU_SPKI_LEN) == 0) {
        *flags = 0;
    } else {
        *flags |= MBEDTLS_X509_BADCERT_OTHER;
    }
    return 0;
}

static void make_key(mbedtls_pk_context *pk, const uint8_t key[LATCHET_MCU_KEY_LEN])
{
    mbedtls_pk_init(pk);
    if (mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
        mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*pk), key,
                             LATCHET_MCU_KEY_LEN) != 0 ||
        mbedtls_ecp_keypair_calc_public(mbedtls_pk_ec(*pk), fill_random, NULL) != 0) {
        _exit(3);
    }
}

/* A certificate that only differs from the usual one by being too long. */
static size_t make_big_cert(mbedtls_pk_context *pk, uint8_t *out, size_t size)
{
    static const uint8_t serial[] = {1};
    static const uint8_t padding[1000];
    mbedtls_x509write_cert w;
    int ret;

    mbedtls_x509write_crt_init(&w);
    mbedtls_x509write_crt_set_version(&w, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&w, pk);
    mbedtls_x509write_crt_set_issuer_key(&w, pk);
    ret = mbedtls_x509write_crt_set_subject_name(&w, "CN=big");
    ret |= mbedtls_x509write_crt_set_issuer_name(&w, "CN=big");
    ret |= mbedtls_x509write_crt_set_serial_raw(&w, (unsigned char *) serial, 1);
    ret |= mbedtls_x509write_crt_set_validity(&w, "20000101000000", "99991231235959");
    /* A private, non-critical extension that only takes up room. */
    ret |= mbedtls_x509write_crt_set_extension(&w, "\x2a\x03\x04", 3, 0, padding,
                                               sizeof(padding));
    if (ret != 0) {
        _exit(3);
    }
    ret = mbedtls_x509write_crt_der(&w, out, size, fill_random, NULL);
    mbedtls_x509write_crt_free(&w);
    if (ret <= 1024) {
        _exit(3);
    }
    memmove(out, out + size - ret, (size_t) ret);
    return (size_t) ret;
}

static int server_write(mbedtls_ssl_context *ssl, const uint8_t *data, size_t len, size_t step)
{
    size_t done = 0;

    while (done < len) {
        size_t want = len - done;
        int ret;

        if (step != 0 && want > step) {
            want = step;
        }
        ret = mbedtls_ssl_write(ssl, data + done, want);
        if (ret <= 0) {
            return -1;
        }
        done += (size_t) ret;
    }
    return 0;
}

static void gateway(int fd, const struct script *s, struct report *r)
{
    static const int suites[] = {MBEDTLS_TLS1_3_AES_128_GCM_SHA256, 0};
    static uint8_t big[2048], buf[20000];
    const char *alpn[2];
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cert, none;
    mbedtls_pk_context pk;
    struct expect_client expect = {s->client_spki, r};
    int ret;

    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cert);
    mbedtls_x509_crt_init(&none);
    make_key(&pk, s->signer->key);
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        _exit(3);
    }
    if (s->big_cert) {
        mbedtls_pk_context own;

        make_key(&own, s->identity->key);
        if (mbedtls_x509_crt_parse_der(&cert, big, make_big_cert(&own, big, sizeof(big))) != 0) {
            _exit(3);
        }
    } else if (mbedtls_x509_crt_parse_der(&cert, s->identity->cert, s->identity->cert_len) != 0) {
        _exit(3);
    }
    if (s->two_certs &&
        mbedtls_x509_crt_parse_der(&cert, s->identity->cert, s->identity->cert_len) != 0) {
        _exit(3);
    }
    mbedtls_ssl_conf_rng(&conf, fill_random, NULL);
    mbedtls_ssl_conf_ciphersuites(&conf, suites);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &none, NULL);
    mbedtls_ssl_conf_verify(&conf, check_client, &expect);
    if (mbedtls_ssl_conf_own_cert(&conf, &cert, &pk) != 0) {
        _exit(3);
    }
    if (s->alpn != NULL) {
        static const char *list[2];

        alpn[0] = s->alpn;
        list[0] = alpn[0];
        list[1] = NULL;
        mbedtls_ssl_conf_alpn_protocols(&conf, list);
    }
    if (mbedtls_ssl_setup(&ssl, &conf) != 0) {
        _exit(3);
    }
    mbedtls_ssl_set_bio(&ssl, &fd, server_send, server_recv, NULL);
    if (mbedtls_ssl_handshake(&ssl) != 0) {
        return;
    }
    r->handshake = 1;
    while (r->request_len < s->request_len) {
        ret = mbedtls_ssl_read(&ssl, r->request + r->request_len,
                               sizeof(r->request) - r->request_len);
        if (ret <= 0) {
            r->client_closed_cleanly = ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
            return;
        }
        r->request_len += (size_t) ret;
    }
    if (s->delay_ms) {
        poll(NULL, 0, s->delay_ms);
    }
    if (s->reply_len && server_write(&ssl, s->reply, s->reply_len, s->reply_step) != 0) {
        return;
    }
    if (s->echo) {
        for (;;) {
            ret = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
            if (ret <= 0) {
                break;
            }
            r->echoed += (size_t) ret;
            if (server_write(&ssl, buf, (size_t) ret, 0) != 0) {
                return;
            }
        }
        r->client_closed_cleanly = ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
        server_write(&ssl, (const uint8_t *) "bye", 3, 0);
    }
    if (s->close == CLOSE_NOTIFY) {
        mbedtls_ssl_close_notify(&ssl);
    } else if (s->close == CLOSE_HANG) {
        while (mbedtls_ssl_read(&ssl, buf, sizeof(buf)) > 0) {
        }
    }
}

/* ---- running one gateway ---- */

static struct client_io conn;
static const latchet_mcu_io io = {&conn, io_send, io_recv};
static pid_t child;
static int report_fd;

static void gateway_start(const struct script *s, size_t max_step, int stutter)
{
    int pair[2], out[2];

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0 || pipe(out) != 0) {
        exit(2);
    }
    fflush(NULL);
    child = fork();
    if (child == 0) {
        static struct report r;

        close(pair[0]);
        close(out[0]);
        gateway(pair[1], s, &r);
        close(pair[1]);
        if (write(out[1], &r, sizeof(r)) != (ssize_t) sizeof(r)) {
            _exit(3);
        }
        _exit(0);
    }
    close(pair[1]);
    close(out[1]);
    memset(&conn, 0, sizeof(conn));
    conn.fd = pair[0];
    conn.max_step = max_step;
    conn.stutter = stutter;
    report_fd = out[0];
}

static struct report gateway_stop(void)
{
    struct report r;
    int status = 0;

    close(conn.fd);
    memset(&r, 0, sizeof(r));
    CHECK(read(report_fd, &r, sizeof(r)) == (ssize_t) sizeof(r));
    close(report_fd);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return r;
}

/* ---- tests ---- */

static latchet_mcu_device dev, gw, other;
static latchet_mcu_session session;

/* A call that fails must leave a session that never held anything closed. */
#define CHECK_REFUSED(expr, want)                \
    do {                                         \
        memset(&session, 0xa5, sizeof(session)); \
        CHECK_ERR(expr, want);                   \
        CHECK(session.state == 0);               \
    } while (0)

static void new_identity(latchet_mcu_device *d, const uint8_t *pin)
{
    uint8_t key[LATCHET_MCU_KEY_LEN];

    CHECK_ERR(latchet_mcu_key_create(&platform, key), LATCHET_MCU_OK);
    CHECK_ERR(latchet_mcu_device_init(d, &platform, key, pin), LATCHET_MCU_OK);
}

static void set_pin(int pinned)
{
    dev.has_gateway = pinned;
    memset(dev.gateway, 0, sizeof(dev.gateway));
    if (pinned) {
        memcpy(dev.gateway, gw.spki, sizeof(dev.gateway));
    }
    memset(&saved, 0, sizeof(saved));
}

static struct script basic(const uint8_t *reply, size_t reply_len, size_t request_len)
{
    struct script s;

    memset(&s, 0, sizeof(s));
    s.identity = &gw;
    s.signer = &gw;
    s.client_spki = dev.spki;
    s.alpn = "latchet-dev/1";
    s.request_len = request_len;
    s.reply = reply;
    s.reply_len = reply_len;
    s.close = CLOSE_NOTIFY;
    return s;
}

static void test_encoding(void)
{
    char out[LATCHET_MCU_CODE_SIZE];
    latchet_mcu_device a, b;
    uint8_t key[LATCHET_MCU_KEY_LEN], bad_pin[LATCHET_MCU_SPKI_LEN];

    CHECK_ERR(latchet_mcu_fingerprint(known_device, out), LATCHET_MCU_OK);
    CHECK(strcmp(out, KNOWN_FINGERPRINT) == 0);
    CHECK_ERR(latchet_mcu_claim_code(known_device, known_gateway, out), LATCHET_MCU_OK);
    CHECK(strcmp(out, KNOWN_CODE) == 0);
    CHECK_ERR(latchet_mcu_fingerprint(NULL, out), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_ERR(latchet_mcu_claim_code(known_device, NULL, out), LATCHET_MCU_ERR_ARGUMENT);

    CHECK_ERR(latchet_mcu_key_create(&platform, key), LATCHET_MCU_OK);
    CHECK_ERR(latchet_mcu_device_init(&a, &platform, key, NULL), LATCHET_MCU_OK);
    CHECK_ERR(latchet_mcu_device_init(&b, &platform, key, known_gateway), LATCHET_MCU_OK);
    CHECK(memcmp(a.spki, b.spki, sizeof(a.spki)) == 0);
    CHECK(a.cert_len == b.cert_len && memcmp(a.cert, b.cert, a.cert_len) == 0);
    CHECK(a.cert_len > 0 && a.cert_len <= LATCHET_MCU_CERT_MAX);
    CHECK(!a.has_gateway && b.has_gateway);
    printf("device certificate: %zu bytes\n", a.cert_len);

    memset(key, 0, sizeof(key));
    CHECK_ERR(latchet_mcu_device_init(&a, &platform, key, NULL), LATCHET_MCU_ERR_KEY);
    memset(key, 0xff, sizeof(key));
    CHECK_ERR(latchet_mcu_device_init(&a, &platform, key, NULL), LATCHET_MCU_ERR_KEY);
    memcpy(bad_pin, known_gateway, sizeof(bad_pin));
    bad_pin[0] = 0x31;
    CHECK_ERR(latchet_mcu_device_init(&a, &platform, b.key, bad_pin), LATCHET_MCU_ERR_ARGUMENT);
}

static void test_arguments(void)
{
    char long_name[LATCHET_MCU_TARGET_MAX + 2], peer[LATCHET_MCU_NAME_SIZE];
    latchet_mcu_claim_result result;
    uint8_t byte = 0;
    size_t n;

    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    conn.fd = -1;
    conn.calls = 0;
    set_pin(1);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, "nas", 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, "", 22), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, long_name, 22), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, "a b", 22), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, "a\nb", 22), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_accept(&session, &dev, &io, 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_REFUSED(latchet_mcu_claim(&session, &dev, NULL, &result), LATCHET_MCU_ERR_ARGUMENT);
    session.state = 0;
    CHECK_ERR(latchet_mcu_read(&session, &byte, 1, &n, 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_ERR(latchet_mcu_write(&session, &byte, 1, &n, 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_ERR(latchet_mcu_shutdown(&session, 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK_ERR(latchet_mcu_accept_wait(&session, peer, 0), LATCHET_MCU_ERR_ARGUMENT);
    CHECK(!latchet_mcu_buffered(&session));
    latchet_mcu_close(&session);

    /* Without a pinned key only claim is possible, and nothing is sent. */
    set_pin(0);
    CHECK_REFUSED(latchet_mcu_dial(&session, &dev, &io, "nas", 22), LATCHET_MCU_ERR_NOT_ENROLLED);
    CHECK_REFUSED(latchet_mcu_accept(&session, &dev, &io, 22), LATCHET_MCU_ERR_NOT_ENROLLED);
    CHECK(conn.calls == 0);
}

static latchet_mcu_error claim_with(struct script s, latchet_mcu_claim_result *result,
                                    struct report *r, size_t step)
{
    latchet_mcu_error error;

    gateway_start(&s, step, step != 0);
    error = latchet_mcu_claim(&session, &dev, &io, result);
    *r = gateway_stop();
    return error;
}

static void test_claim(void)
{
    static const uint8_t approved[] = {0}, pending[] = {1}, full[] = {3}, bad[] = {2},
                         twice[] = {1, 1};
    latchet_mcu_claim_result result;
    struct report r;
    struct script s;
    char code[LATCHET_MCU_CODE_SIZE];
    size_t step;

    for (step = 0; step <= 1; step++) {
        set_pin(0);
        CHECK_ERR(claim_with(basic(pending, 1, 2), &result, &r, step), LATCHET_MCU_OK);
        CHECK(result.status == LATCHET_MCU_CLAIM_PENDING);
        CHECK(r.handshake && r.client_key_seen && r.request_len == 2);
        CHECK(r.request[0] == 1 && r.request[1] == 3);
        CHECK(saved.calls == 1 && memcmp(saved.spki, gw.spki, sizeof(gw.spki)) == 0);
        CHECK(dev.has_gateway);
        latchet_mcu_claim_code(dev.spki, gw.spki, code);
        CHECK(strcmp(result.code, code) == 0);
    }
    /* The same key, now pinned, approves. */
    CHECK_ERR(claim_with(basic(approved, 1, 2), &result, &r, 0), LATCHET_MCU_OK);
    CHECK(result.status == LATCHET_MCU_CLAIM_APPROVED && saved.calls == 1);

    set_pin(0);
    CHECK_ERR(claim_with(basic(full, 1, 2), &result, &r, 0), LATCHET_MCU_OK);
    CHECK(result.status == LATCHET_MCU_CLAIM_LIST_FULL && saved.calls == 1);
    set_pin(0);
    CHECK_ERR(claim_with(basic(bad, 1, 2), &result, &r, 0), LATCHET_MCU_ERR_PROTOCOL);
    CHECK_ERR(claim_with(basic(twice, 2, 2), &result, &r, 0), LATCHET_MCU_ERR_PROTOCOL);
    CHECK_ERR(claim_with(basic(NULL, 0, 2), &result, &r, 0), LATCHET_MCU_ERR_CLOSED);
    s = basic(pending, 1, 2);
    s.close = CLOSE_TCP;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_OK);
    set_pin(0);
    s.close = CLOSE_HANG;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_TIMEOUT);
    s = basic(NULL, 0, 2);
    s.close = CLOSE_HANG;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_TIMEOUT);

    /*
     * The key is saved before the device shows its own: if saving fails, the
     * gateway has seen nothing of the device.
     */
    set_pin(0);
    saved.fail = 1;
    CHECK_ERR(claim_with(basic(pending, 1, 2), &result, &r, 0), LATCHET_MCU_ERR_STORE);
    CHECK(saved.calls == 1 && !dev.has_gateway);
    CHECK(!r.handshake && !r.client_key_seen && r.request_len == 0);

    /* So a gateway that drops the device once it has its key is already pinned. */
    {
        struct script drop = basic(pending, 1, 2);

        drop.client_spki = NULL;
        set_pin(0);
        CHECK(claim_with(drop, &result, &r, 0) != LATCHET_MCU_OK);
        CHECK(r.client_key_seen && saved.calls == 1 && dev.has_gateway);
    }
}

/* Every way a gateway can fail to be the right one. Nothing is sent to it. */
static void test_identity(void)
{
    static const uint8_t pending[] = {1};
    latchet_mcu_claim_result result;
    struct report r;
    struct script s;
    int pinned;

    /* Another key than the pinned one. */
    set_pin(1);
    s = basic(pending, 1, 2);
    s.identity = s.signer = &other;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_GATEWAY_KEY);
    CHECK(!r.handshake && !r.client_key_seen && r.request_len == 0);
    gateway_start(&s, 0, 0);
    CHECK_ERR(latchet_mcu_dial(&session, &dev, &io, "nas", 22), LATCHET_MCU_ERR_GATEWAY_KEY);
    r = gateway_stop();
    CHECK(!r.client_key_seen && r.request_len == 0);

    /* The right certificate, signed for with another key. */
    for (pinned = 0; pinned <= 1; pinned++) {
        set_pin(pinned);
        s = basic(pending, 1, 2);
        s.signer = &other;
        CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_TLS);
        CHECK(!r.handshake && !r.client_key_seen && r.request_len == 0);
        CHECK(saved.calls == 0);
    }

    set_pin(0);
    s = basic(pending, 1, 2);
    s.big_cert = 1;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_GATEWAY_KEY);
    CHECK(!r.client_key_seen && saved.calls == 0);
    s = basic(pending, 1, 2);
    s.two_certs = 1;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_GATEWAY_KEY);
    CHECK(!r.client_key_seen && saved.calls == 0);

    /* No ALPN at all, and a gateway that only speaks another protocol. */
    s = basic(pending, 1, 2);
    s.alpn = NULL;
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_ALPN);
    CHECK(r.request_len == 0 && saved.calls == 0);
    s.alpn = "h2";
    CHECK_ERR(claim_with(s, &result, &r, 0), LATCHET_MCU_ERR_REFUSED);
    CHECK(r.request_len == 0 && saved.calls == 0);

    /* The gateway does not know this device: claim mode is closed. */
    set_pin(1);
    s = basic(pending, 1, 2);
    s.client_spki = NULL;
    /* The alert can be lost when the gateway closes while the device still sends. */
    latchet_mcu_error error = claim_with(s, &result, &r, 0);
    CHECK(error == LATCHET_MCU_ERR_REFUSED || error == LATCHET_MCU_ERR_CLOSED);
    CHECK(r.client_key_seen && r.request_len == 0 && saved.calls == 0);
}

static latchet_mcu_error dial_with(const struct script *s, struct report *r, size_t step)
{
    latchet_mcu_error error;

    gateway_start(s, step, step != 0);
    error = latchet_mcu_dial(&session, &dev, &io, "nas", 0x1f90);
    if (error != LATCHET_MCU_OK) {
        *r = gateway_stop();
    }
    return error;
}

/* Reads until something other than data comes and returns it. */
static latchet_mcu_error drain(uint8_t *out, size_t size, size_t *total)
{
    latchet_mcu_error error;
    size_t n;

    *total = 0;
    do {
        error = latchet_mcu_read(&session, out + *total, size - *total, &n, 2000);
        if (error == LATCHET_MCU_OK) {
            *total += n;
        }
    } while (error == LATCHET_MCU_OK && *total < size);
    return error;
}

static latchet_mcu_error write_fully(const uint8_t *data, size_t len)
{
    size_t done = 0, n;

    while (done < len) {
        latchet_mcu_error error = latchet_mcu_write(&session, data + done, len - done, &n, 0);

        if (error == LATCHET_MCU_OK) {
            CHECK(n <= 4096);
            done += n;
        } else if (error != LATCHET_MCU_AGAIN) {
            return error;
        }
    }
    return LATCHET_MCU_OK;
}

static void test_dial(void)
{
    static const uint8_t expected[] = {1, 1, 0x1f, 0x90, 3, 'n', 'a', 's'};
    static const uint8_t ok_data[] = {0, 'h', 'e', 'l', 'l', 'o'};
    static const struct {
        uint8_t status;
        latchet_mcu_error error;
    } refusals[] = {{1, LATCHET_MCU_ERR_DENIED},
                    {2, LATCHET_MCU_ERR_NOT_PUBLISHED},
                    {3, LATCHET_MCU_ERR_UNREACHABLE},
                    {4, LATCHET_MCU_ERR_UNSUPPORTED},
                    {200, LATCHET_MCU_ERR_UNSUPPORTED}};
    static uint8_t out[40000], data[12000];
    struct report r;
    struct script s;
    size_t i, n, step;

    set_pin(1);
    for (i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
        s = basic(&refusals[i].status, 1, sizeof(expected));
        CHECK_ERR(dial_with(&s, &r, 0), refusals[i].error);
        CHECK(r.request_len == sizeof(expected) &&
              memcmp(r.request, expected, sizeof(expected)) == 0);
    }
    s = basic(NULL, 0, sizeof(expected));
    CHECK_ERR(dial_with(&s, &r, 0), LATCHET_MCU_ERR_CLOSED);
    s.close = CLOSE_TCP;
    CHECK_ERR(dial_with(&s, &r, 0), LATCHET_MCU_ERR_CLOSED);
    s.close = CLOSE_HANG;
    CHECK_ERR(dial_with(&s, &r, 0), LATCHET_MCU_ERR_TIMEOUT);

    /* Data right behind the status byte, delivered a byte at a time. */
    for (step = 0; step <= 1; step++) {
        s = basic(ok_data, sizeof(ok_data), sizeof(expected));
        s.reply_step = step ? 1 : 0;
        CHECK_ERR(dial_with(&s, &r, step), LATCHET_MCU_OK);
        CHECK_ERR(drain(out, sizeof(out), &n), LATCHET_MCU_END);
        CHECK(n == 5 && memcmp(out, "hello", 5) == 0);
        latchet_mcu_close(&session);
        gateway_stop();
    }

    /* Both directions, then half-close and read what is left. */
    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t) (i * 31 + i / 251);
    }
    for (step = 0; step <= 1; step++) {
        size_t got;

        s = basic(ok_data, 1, sizeof(expected));
        s.echo = 1;
        CHECK_ERR(dial_with(&s, &r, step ? 3 : 0), LATCHET_MCU_OK);
        CHECK_ERR(write_fully(data, sizeof(data)), LATCHET_MCU_OK);
        CHECK_ERR(drain(out, sizeof(data), &got), LATCHET_MCU_OK);
        CHECK(got == sizeof(data) && memcmp(out, data, got) == 0);
        CHECK_ERR(latchet_mcu_shutdown(&session, 2000), LATCHET_MCU_OK);
        CHECK_ERR(drain(out, sizeof(out), &got), LATCHET_MCU_END);
        CHECK(got == 3 && memcmp(out, "bye", 3) == 0);
        latchet_mcu_close(&session);
        r = gateway_stop();
        CHECK(r.echoed == sizeof(data) && r.client_closed_cleanly);
    }

    /* A stream cut without close_notify is not a complete stream. */
    s = basic(ok_data, sizeof(ok_data), sizeof(expected));
    s.close = CLOSE_TCP;
    CHECK_ERR(dial_with(&s, &r, 0), LATCHET_MCU_OK);
    CHECK_ERR(drain(out, sizeof(out), &n), LATCHET_MCU_ERR_TRUNCATED);
    CHECK(n == 5);
    latchet_mcu_close(&session);
    gateway_stop();

    /* A record larger than the gateway may send does not fit and is refused. */
    {
        static uint8_t reply[9001];

        reply[0] = 0;
        memset(reply + 1, 'x', sizeof(reply) - 1);
        s = basic(reply, sizeof(reply), sizeof(expected));
        gateway_start(&s, 0, 0);
        latchet_mcu_error error = latchet_mcu_dial(&session, &dev, &io, "nas", 0x1f90);
        CHECK_ERR(error, LATCHET_MCU_ERR_TLS);
        latchet_mcu_close(&session);
        gateway_stop();
    }
}

static latchet_mcu_error accept_with(const uint8_t *reply, size_t len, size_t step,
                                     char *peer, struct report *r)
{
    static const uint8_t expected[] = {1, 2, 0x00, 0x16};
    struct script s = basic(reply, len, sizeof(expected));
    latchet_mcu_error error;

    s.reply_step = step ? 1 : 0;
    gateway_start(&s, step, step != 0);
    CHECK_ERR(latchet_mcu_accept(&session, &dev, &io, 22), LATCHET_MCU_OK);
    error = latchet_mcu_accept_wait(&session, peer, 5000);
    if (error != LATCHET_MCU_OK) {
        *r = gateway_stop();
        CHECK(r->request_len == 4 && memcmp(r->request, expected, 4) == 0);
    }
    return error;
}

static void test_accept(void)
{
    static const uint8_t good[] = {0, 3, 'p', 'c', '1', 'd', 'a', 't', 'a'};
    static const uint8_t refused[] = {2}, empty[] = {0, 0}, control[] = {0, 2, 'a', 0x1b},
                         cut[] = {0, 9, 'a', 'b'}, no_len[] = {0};
    static uint8_t long_name[2 + 255], out[64];
    char peer[LATCHET_MCU_NAME_SIZE];
    struct report r;
    struct script s;
    size_t n, step;

    set_pin(1);
    for (step = 0; step <= 1; step++) {
        CHECK_ERR(accept_with(good, sizeof(good), step, peer, &r), LATCHET_MCU_OK);
        CHECK(strcmp(peer, "pc1") == 0);
        CHECK_ERR(drain(out, sizeof(out), &n), LATCHET_MCU_END);
        CHECK(n == 4 && memcmp(out, "data", 4) == 0);
        latchet_mcu_close(&session);
        gateway_stop();
    }
    long_name[1] = 255;
    memset(long_name + 2, 'n', 255);
    CHECK_ERR(accept_with(long_name, sizeof(long_name), 0, peer, &r), LATCHET_MCU_OK);
    CHECK(strlen(peer) == 255);
    latchet_mcu_close(&session);
    gateway_stop();

    CHECK_ERR(accept_with(refused, 1, 0, peer, &r), LATCHET_MCU_ERR_NOT_PUBLISHED);
    CHECK_ERR(accept_with(empty, 2, 0, peer, &r), LATCHET_MCU_ERR_PROTOCOL);
    CHECK_ERR(accept_with(control, 4, 0, peer, &r), LATCHET_MCU_ERR_PROTOCOL);
    CHECK_ERR(accept_with(cut, 4, 0, peer, &r), LATCHET_MCU_ERR_CLOSED);
    CHECK_ERR(accept_with(no_len, 1, 0, peer, &r), LATCHET_MCU_ERR_CLOSED);
    CHECK(peer[0] == '\0');

    /* A wait that runs out keeps the session, and the stream still arrives. */
    s = basic(good, sizeof(good), 4);
    s.delay_ms = 1500;
    gateway_start(&s, 0, 0);
    CHECK_ERR(latchet_mcu_accept(&session, &dev, &io, 22), LATCHET_MCU_OK);
    CHECK_ERR(latchet_mcu_accept_wait(&session, peer, 10), LATCHET_MCU_AGAIN);
    CHECK_ERR(latchet_mcu_accept_wait(&session, peer, LATCHET_MCU_FOREVER), LATCHET_MCU_OK);
    CHECK(strcmp(peer, "pc1") == 0);
    latchet_mcu_close(&session);
    gateway_stop();
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    CHECK(psa_crypto_init() == PSA_SUCCESS);
    new_identity(&gw, NULL);
    new_identity(&other, NULL);
    new_identity(&dev, NULL);

    test_encoding();
    test_arguments();
    test_claim();
    test_identity();
    test_dial();
    test_accept();

    printf("unit: %d checks, %d failed\n", checks, failures);
    return failures != 0;
}
