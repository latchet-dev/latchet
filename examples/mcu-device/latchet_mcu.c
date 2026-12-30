/*
 * The device link of docs/spec/mcu-gateway.md on mbedTLS 3.6.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "latchet_mcu.h"

#include <string.h>

#include <mbedtls/asn1.h>
#include <mbedtls/ecp.h>
#include <mbedtls/net_sockets.h> /* only for the error codes of the callbacks */
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509.h>
#include <psa/crypto.h>

#if MBEDTLS_SSL_IN_CONTENT_LEN < 4096
#error "the gateway sends records of up to 4096 bytes"
#endif

#define VERSION 1
#define KIND_DIAL 1
#define KIND_ACCEPT 2
#define KIND_CLAIM 3
#define GATEWAY_CERT_MAX 1024
/* Offset of the uncompressed point inside the SubjectPublicKeyInfo. */
#define POINT_AT 26
#define POINT_LEN 65

enum { STATE_CLOSED = 0, STATE_ACCEPTING, STATE_STREAM };

/* Everything before the coordinates of an uncompressed P-256 key. */
static const uint8_t spki_prefix[POINT_AT + 1] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};

static const int suites[] = {MBEDTLS_TLS1_3_AES_128_GCM_SHA256, 0};
static const uint16_t groups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
                                  MBEDTLS_SSL_IANA_TLS_GROUP_NONE};
static const uint16_t signatures[] = {MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
                                      MBEDTLS_TLS1_3_SIG_NONE};
static const char *alpn[] = {"latchet-dev/1", NULL};

static int spki_valid(const uint8_t *spki)
{
    return memcmp(spki, spki_prefix, sizeof(spki_prefix)) == 0;
}

/* The first 80 bits of the digest in RFC 4648 base32, as "ABCD-EFGH-JKLM-NPQR". */
static latchet_mcu_error short_hash(const uint8_t *data, size_t len, char *out)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    uint8_t digest[32];
    uint32_t bits = 0;
    unsigned have = 0;
    size_t at = 0;
    int i;

    if (mbedtls_sha256(data, len, digest, 0) != 0) {
        return LATCHET_MCU_ERR_CRYPTO;
    }
    for (i = 0; i < 10; i++) {
        bits = bits << 8 | digest[i];
        have += 8;
        while (have >= 5) {
            have -= 5;
            if (at % 5 == 4) {
                out[at++] = '-';
            }
            out[at++] = alphabet[(bits >> have) & 31];
        }
    }
    out[at] = '\0';
    return LATCHET_MCU_OK;
}

latchet_mcu_error latchet_mcu_fingerprint(const uint8_t spki[LATCHET_MCU_SPKI_LEN],
                                          char out[LATCHET_MCU_CODE_SIZE])
{
    if (spki == NULL || out == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    return short_hash(spki, LATCHET_MCU_SPKI_LEN, out);
}

latchet_mcu_error latchet_mcu_claim_code(const uint8_t device_spki[LATCHET_MCU_SPKI_LEN],
                                         const uint8_t gateway_spki[LATCHET_MCU_SPKI_LEN],
                                         char out[LATCHET_MCU_CODE_SIZE])
{
    uint8_t both[2 * LATCHET_MCU_SPKI_LEN];

    if (device_spki == NULL || gateway_spki == NULL || out == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    memcpy(both, device_spki, LATCHET_MCU_SPKI_LEN);
    memcpy(both + LATCHET_MCU_SPKI_LEN, gateway_spki, LATCHET_MCU_SPKI_LEN);
    return short_hash(both, sizeof(both), out);
}

latchet_mcu_error latchet_mcu_key_create(const latchet_mcu_platform *platform,
                                         uint8_t key[LATCHET_MCU_KEY_LEN])
{
    mbedtls_ecp_keypair pair;
    size_t len = 0;
    latchet_mcu_error result = LATCHET_MCU_OK;

    if (platform == NULL || platform->random == NULL || key == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    mbedtls_ecp_keypair_init(&pair);
    if (mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &pair, platform->random,
                            platform->ctx) != 0) {
        result = LATCHET_MCU_ERR_RANDOM;
    } else if (mbedtls_ecp_write_key_ext(&pair, &len, key, LATCHET_MCU_KEY_LEN) != 0 ||
               len != LATCHET_MCU_KEY_LEN) {
        result = LATCHET_MCU_ERR_CRYPTO;
    }
    mbedtls_ecp_keypair_free(&pair);
    return result;
}

/* Loads the private scalar and computes or checks the public point. */
static int load_key(mbedtls_pk_context *pk, const latchet_mcu_device *device, int derive)
{
    mbedtls_ecp_keypair *pair;
    int ret = mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));

    if (ret != 0) {
        return ret;
    }
    pair = mbedtls_pk_ec(*pk);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, pair, device->key, LATCHET_MCU_KEY_LEN);
    if (ret != 0) {
        return ret;
    }
    if (derive) {
        return mbedtls_ecp_keypair_calc_public(pair, device->platform.random,
                                               device->platform.ctx);
    }
    return mbedtls_ecp_point_read_binary(&pair->MBEDTLS_PRIVATE(grp), &pair->MBEDTLS_PRIVATE(Q),
                                         device->spki + POINT_AT, POINT_LEN);
}

static int write_certificate(latchet_mcu_device *device, mbedtls_pk_context *pk)
{
    static const uint8_t serial[] = {1};
    mbedtls_x509write_cert writer;
    int ret;

    mbedtls_x509write_crt_init(&writer);
    mbedtls_x509write_crt_set_version(&writer, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&writer, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&writer, pk);
    mbedtls_x509write_crt_set_issuer_key(&writer, pk);
    ret = mbedtls_x509write_crt_set_subject_name(&writer, "CN=latchet-device");
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_issuer_name(&writer, "CN=latchet-device");
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_serial_raw(&writer, (unsigned char *) serial,
                                                   sizeof(serial));
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_validity(&writer, "20000101000000", "99991231235959");
    }
    if (ret == 0) {
        /* The DER ends at the end of the buffer. */
        ret = mbedtls_x509write_crt_der(&writer, device->cert, sizeof(device->cert),
                                        device->platform.random, device->platform.ctx);
        if (ret > 0) {
            device->cert_len = (size_t) ret;
            memmove(device->cert, device->cert + sizeof(device->cert) - ret, (size_t) ret);
            ret = 0;
        }
    }
    mbedtls_x509write_crt_free(&writer);
    return ret;
}

latchet_mcu_error latchet_mcu_device_init(latchet_mcu_device *device,
                                          const latchet_mcu_platform *platform,
                                          const uint8_t key[LATCHET_MCU_KEY_LEN],
                                          const uint8_t *gateway)
{
    mbedtls_pk_context pk;
    uint8_t der[128];
    latchet_mcu_error result = LATCHET_MCU_OK;
    int len;

    if (device == NULL || platform == NULL || platform->random == NULL ||
        platform->now_ms == NULL || platform->save_gateway_key == NULL || key == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    if (gateway != NULL && !spki_valid(gateway)) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    memset(device, 0, sizeof(*device));
    if (psa_crypto_init() != PSA_SUCCESS) {
        return LATCHET_MCU_ERR_CRYPTO;
    }
    device->platform = *platform;
    memcpy(device->key, key, LATCHET_MCU_KEY_LEN);
    if (gateway != NULL) {
        memcpy(device->gateway, gateway, LATCHET_MCU_SPKI_LEN);
        device->has_gateway = 1;
    }

    mbedtls_pk_init(&pk);
    if (load_key(&pk, device, 1) != 0) {
        result = LATCHET_MCU_ERR_KEY;
    } else {
        len = mbedtls_pk_write_pubkey_der(&pk, der, sizeof(der));
        if (len != LATCHET_MCU_SPKI_LEN) {
            result = LATCHET_MCU_ERR_CRYPTO;
        } else {
            memcpy(device->spki, der + sizeof(der) - len, LATCHET_MCU_SPKI_LEN);
            if (write_certificate(device, &pk) != 0) {
                result = LATCHET_MCU_ERR_CRYPTO;
            }
        }
    }
    mbedtls_pk_free(&pk);
    if (result != LATCHET_MCU_OK) {
        latchet_mcu_device_wipe(device);
    }
    return result;
}

void latchet_mcu_device_wipe(latchet_mcu_device *device)
{
    if (device != NULL) {
        mbedtls_platform_zeroize(device, sizeof(*device));
    }
}

static void set_deadline(latchet_mcu_session *s, uint32_t timeout_ms)
{
    s->deadline_start = s->device->platform.now_ms(s->device->platform.ctx);
    s->deadline_len = timeout_ms;
}

static uint32_t time_left(const latchet_mcu_session *s)
{
    uint32_t used;

    if (s->deadline_len == LATCHET_MCU_FOREVER) {
        return LATCHET_MCU_FOREVER;
    }
    used = s->device->platform.now_ms(s->device->platform.ctx) - s->deadline_start;
    return used >= s->deadline_len ? 0 : s->deadline_len - used;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    latchet_mcu_session *s = ctx;
    int n = s->io.send(s->io.ctx, buf, len, time_left(s));

    if (n == LATCHET_MCU_IO_AGAIN || n == 0) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (n < 0 || (size_t) n > len) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    latchet_mcu_session *s = ctx;
    uint32_t left = time_left(s);
    int n;

    /* A peer that trickles bytes must not stretch a deadline. */
    if (left == 0 && s->deadline_len != 0) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    n = s->io.recv(s->io.ctx, buf, len, left);
    if (n == LATCHET_MCU_IO_AGAIN) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (n < 0 || (size_t) n > len) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return n; /* 0 is end of file */
}

/*
 * This replaces the certificate chain check and nothing else: mbedTLS still
 * verifies CertificateVerify against the key in this certificate. Only the
 * public key counts, so names, dates and signatures are not looked at.
 */
static int check_gateway(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    latchet_mcu_session *s = ctx;

    if (depth != 0 || crt->next != NULL || crt->raw.len > GATEWAY_CERT_MAX ||
        crt->pk_raw.len != LATCHET_MCU_SPKI_LEN || !spki_valid(crt->pk_raw.p)) {
        s->peer_rejected = 1;
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    if (s->device->has_gateway &&
        memcmp(crt->pk_raw.p, s->device->gateway, LATCHET_MCU_SPKI_LEN) != 0) {
        s->peer_rejected = 1;
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    memcpy(s->peer, crt->pk_raw.p, LATCHET_MCU_SPKI_LEN);
    s->peer_seen = 1;
    *flags = 0;
    return 0;
}

static latchet_mcu_error map_error(const latchet_mcu_session *s, int ret)
{
    if (s->peer_rejected) {
        return LATCHET_MCU_ERR_GATEWAY_KEY;
    }
    switch (ret) {
    case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE:
        return LATCHET_MCU_ERR_REFUSED;
    case MBEDTLS_ERR_NET_SEND_FAILED:
    case MBEDTLS_ERR_NET_RECV_FAILED:
    case MBEDTLS_ERR_NET_CONN_RESET:
        return LATCHET_MCU_ERR_IO;
    case MBEDTLS_ERR_SSL_CONN_EOF:
        return LATCHET_MCU_ERR_CLOSED;
    case MBEDTLS_ERR_SSL_ALLOC_FAILED:
        return LATCHET_MCU_ERR_CRYPTO;
    default:
        return LATCHET_MCU_ERR_TLS;
    }
}

/*
 * Until the gateway has answered, a reset means it closed the session: it may
 * do so while the device is still sending, and its alert is then lost.
 */
static latchet_mcu_error closed_early(latchet_mcu_error error)
{
    return error == LATCHET_MCU_ERR_IO ? LATCHET_MCU_ERR_CLOSED : error;
}

static int would_block(int ret)
{
    return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE;
}

void latchet_mcu_close(latchet_mcu_session *s)
{
    if (s == NULL || s->state == STATE_CLOSED) {
        return;
    }
    mbedtls_ssl_free(&s->ssl);
    mbedtls_ssl_config_free(&s->conf);
    mbedtls_x509_crt_free(&s->own_cert);
    mbedtls_x509_crt_free(&s->no_ca);
    mbedtls_pk_free(&s->key);
    mbedtls_platform_zeroize(s->answer, sizeof(s->answer));
    s->state = STATE_CLOSED;
}

/*
 * Runs when the gateway has proved its key and before the device sends its
 * certificate. An unpinned device pins here, so whoever is listening has to
 * settle on a gateway key before it learns the device key. That order is what
 * makes a matching claim code hard to arrange; do not move the pin later.
 */
static latchet_mcu_error meet_gateway(latchet_mcu_session *s)
{
    latchet_mcu_device *device = s->device;
    const char *chosen = mbedtls_ssl_get_alpn_protocol(&s->ssl);

    /* A server that asks for no key, or resumes one, must not get through. */
    if (!s->peer_seen) {
        return LATCHET_MCU_ERR_TLS;
    }
    if (chosen == NULL || strcmp(chosen, alpn[0]) != 0) {
        return LATCHET_MCU_ERR_ALPN;
    }
    if (!device->has_gateway) {
        if (device->platform.save_gateway_key(device->platform.ctx, s->peer) != 0) {
            return LATCHET_MCU_ERR_STORE;
        }
        memcpy(device->gateway, s->peer, LATCHET_MCU_SPKI_LEN);
        device->has_gateway = 1;
    }
    return LATCHET_MCU_OK;
}

static latchet_mcu_error start(latchet_mcu_session *s, latchet_mcu_device *device,
                               const latchet_mcu_io *io)
{
    int ret;
    int met = 0;

    memset(s, 0, sizeof(*s));
    s->device = device;
    s->io = *io;
    mbedtls_ssl_init(&s->ssl);
    mbedtls_ssl_config_init(&s->conf);
    mbedtls_x509_crt_init(&s->own_cert);
    mbedtls_x509_crt_init(&s->no_ca);
    mbedtls_pk_init(&s->key);
    s->state = STATE_STREAM;

    if (mbedtls_x509_crt_parse_der_nocopy(&s->own_cert, device->cert, device->cert_len) != 0 ||
        load_key(&s->key, device, 0) != 0 ||
        mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        return LATCHET_MCU_ERR_CRYPTO;
    }
    mbedtls_ssl_conf_rng(&s->conf, device->platform.random, device->platform.ctx);
    mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_tls13_key_exchange_modes(&s->conf,
                                              MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    mbedtls_ssl_conf_session_tickets(&s->conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif
    mbedtls_ssl_conf_ciphersuites(&s->conf, suites);
    mbedtls_ssl_conf_groups(&s->conf, groups);
    mbedtls_ssl_conf_sig_algs(&s->conf, signatures);
    /* mbedTLS insists on a trust anchor list; an empty one trusts nothing. */
    mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&s->conf, &s->no_ca, NULL);
    mbedtls_ssl_conf_verify(&s->conf, check_gateway, s);
    if (mbedtls_ssl_conf_alpn_protocols(&s->conf, alpn) != 0 ||
        mbedtls_ssl_conf_own_cert(&s->conf, &s->own_cert, &s->key) != 0 ||
        mbedtls_ssl_setup(&s->ssl, &s->conf) != 0 ||
        mbedtls_ssl_set_hostname(&s->ssl, NULL) != 0) {
        return LATCHET_MCU_ERR_CRYPTO;
    }
    mbedtls_ssl_set_bio(&s->ssl, s, bio_send, bio_recv, NULL);

    set_deadline(s, LATCHET_MCU_HANDSHAKE_TIMEOUT_MS);
    while (!mbedtls_ssl_is_handshake_over(&s->ssl)) {
        /* mbedTLS has no public call that says which message comes next. */
        if (!met && s->ssl.MBEDTLS_PRIVATE(state) == MBEDTLS_SSL_CLIENT_CERTIFICATE) {
            latchet_mcu_error error = meet_gateway(s);

            if (error != LATCHET_MCU_OK) {
                return error;
            }
            met = 1;
        }
        ret = mbedtls_ssl_handshake_step(&s->ssl);
        if (ret == 0) {
            continue;
        }
        if (!would_block(ret)) {
            return s->peer_seen ? closed_early(map_error(s, ret)) : map_error(s, ret);
        }
        if (time_left(s) == 0) {
            return LATCHET_MCU_ERR_TIMEOUT;
        }
    }
    return met ? LATCHET_MCU_OK : LATCHET_MCU_ERR_TLS;
}

latchet_mcu_error latchet_mcu_read(latchet_mcu_session *s, uint8_t *buf, size_t len, size_t *n,
                                   uint32_t timeout_ms)
{
    int ret;

    if (s == NULL || s->state != STATE_STREAM || buf == NULL || n == NULL || len == 0) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    *n = 0;
    set_deadline(s, timeout_ms);
    for (;;) {
        ret = mbedtls_ssl_read(&s->ssl, buf, len);
        if (ret > 0) {
            *n = (size_t) ret;
            return LATCHET_MCU_OK;
        }
        if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            return LATCHET_MCU_END;
        }
        if (ret == 0 || ret == MBEDTLS_ERR_SSL_CONN_EOF) {
            return LATCHET_MCU_ERR_TRUNCATED;
        }
        if (!would_block(ret)) {
            return map_error(s, ret);
        }
        if (time_left(s) == 0) {
            return LATCHET_MCU_AGAIN;
        }
    }
}

latchet_mcu_error latchet_mcu_write(latchet_mcu_session *s, const uint8_t *buf, size_t len,
                                    size_t *n, uint32_t timeout_ms)
{
    int ret;

    if (s == NULL || s->state != STATE_STREAM || buf == NULL || n == NULL || len == 0) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    *n = 0;
    if (len > LATCHET_MCU_RECORD_MAX) {
        len = LATCHET_MCU_RECORD_MAX;
    }
    set_deadline(s, timeout_ms);
    for (;;) {
        ret = mbedtls_ssl_write(&s->ssl, buf, len);
        if (ret > 0) {
            *n = (size_t) ret;
            return LATCHET_MCU_OK;
        }
        if (ret != 0 && !would_block(ret)) {
            return map_error(s, ret);
        }
        if (time_left(s) == 0) {
            return LATCHET_MCU_AGAIN;
        }
    }
}

int latchet_mcu_buffered(const latchet_mcu_session *s)
{
    return s != NULL && s->state == STATE_STREAM && mbedtls_ssl_check_pending(&s->ssl);
}

latchet_mcu_error latchet_mcu_shutdown(latchet_mcu_session *s, uint32_t timeout_ms)
{
    int ret;

    if (s == NULL || s->state != STATE_STREAM) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    set_deadline(s, timeout_ms);
    while ((ret = mbedtls_ssl_close_notify(&s->ssl)) != 0) {
        if (!would_block(ret)) {
            return map_error(s, ret);
        }
        if (time_left(s) == 0) {
            return LATCHET_MCU_AGAIN;
        }
    }
    return LATCHET_MCU_OK;
}

/* Reads until the answer buffer holds `want` bytes, keeping partial ones. */
static latchet_mcu_error read_answer(latchet_mcu_session *s, size_t want)
{
    while (s->answer_len < want) {
        size_t n;
        uint32_t left = time_left(s);
        uint32_t start_at = s->deadline_start;
        uint32_t total = s->deadline_len;
        latchet_mcu_error result = latchet_mcu_read(s, s->answer + s->answer_len,
                                                    want - s->answer_len, &n, left);

        s->deadline_start = start_at;
        s->deadline_len = total;
        if (result == LATCHET_MCU_END || result == LATCHET_MCU_ERR_TRUNCATED) {
            return LATCHET_MCU_ERR_CLOSED;
        }
        if (result != LATCHET_MCU_OK) {
            return closed_early(result);
        }
        s->answer_len += n;
    }
    return LATCHET_MCU_OK;
}

static latchet_mcu_error send_request(latchet_mcu_session *s, const uint8_t *request, size_t len)
{
    size_t done = 0;

    set_deadline(s, LATCHET_MCU_HANDSHAKE_TIMEOUT_MS);
    while (done < len) {
        int ret = mbedtls_ssl_write(&s->ssl, request + done, len - done);

        if (ret > 0) {
            done += (size_t) ret;
        } else if (ret != 0 && !would_block(ret)) {
            /*
             * In TLS 1.3 the gateway judges the device's certificate after the
             * device's handshake is over; its alert explains a failed send.
             */
            uint8_t ignored;

            if (mbedtls_ssl_read(&s->ssl, &ignored, 1) == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
                return LATCHET_MCU_ERR_REFUSED;
            }
            return closed_early(map_error(s, ret));
        }
        if (time_left(s) == 0 && done < len) {
            return LATCHET_MCU_ERR_TIMEOUT;
        }
    }
    return LATCHET_MCU_OK;
}

static latchet_mcu_error status_error(uint8_t status)
{
    switch (status) {
    case 0x00:
        return LATCHET_MCU_OK;
    case 0x01:
        return LATCHET_MCU_ERR_DENIED;
    case 0x02:
        return LATCHET_MCU_ERR_NOT_PUBLISHED;
    case 0x03:
        return LATCHET_MCU_ERR_UNREACHABLE;
    default:
        return LATCHET_MCU_ERR_UNSUPPORTED;
    }
}

/* Reads the single claim byte and makes sure nothing follows it. */
static latchet_mcu_error claim_answer(latchet_mcu_session *s)
{
    uint8_t extra;
    size_t n;
    latchet_mcu_error result;

    set_deadline(s, LATCHET_MCU_HANDSHAKE_TIMEOUT_MS);
    result = read_answer(s, 1);
    if (result == LATCHET_MCU_AGAIN) {
        return LATCHET_MCU_ERR_TIMEOUT;
    }
    if (result != LATCHET_MCU_OK) {
        return result;
    }
    result = latchet_mcu_read(s, &extra, 1, &n, time_left(s));
    if (result == LATCHET_MCU_OK) {
        return LATCHET_MCU_ERR_PROTOCOL;
    }
    if (result == LATCHET_MCU_AGAIN) {
        return LATCHET_MCU_ERR_TIMEOUT;
    }
    if (result != LATCHET_MCU_END && result != LATCHET_MCU_ERR_TRUNCATED) {
        return result;
    }
    if (s->answer[0] != LATCHET_MCU_CLAIM_APPROVED && s->answer[0] != LATCHET_MCU_CLAIM_PENDING &&
        s->answer[0] != LATCHET_MCU_CLAIM_LIST_FULL) {
        return LATCHET_MCU_ERR_PROTOCOL;
    }
    return LATCHET_MCU_OK;
}

latchet_mcu_error latchet_mcu_claim(latchet_mcu_session *s, latchet_mcu_device *device,
                                    const latchet_mcu_io *io, latchet_mcu_claim_result *out)
{
    static const uint8_t request[] = {VERSION, KIND_CLAIM};
    latchet_mcu_error result;

    if (s == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    s->state = STATE_CLOSED;
    if (device == NULL || device->cert_len == 0 || io == NULL || io->send == NULL ||
        io->recv == NULL || out == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    result = start(s, device, io);
    if (result == LATCHET_MCU_OK) {
        result = send_request(s, request, sizeof(request));
    }
    if (result == LATCHET_MCU_OK) {
        result = claim_answer(s);
    }
    if (result == LATCHET_MCU_OK) {
        out->status = (latchet_mcu_claim_status) s->answer[0];
        result = latchet_mcu_fingerprint(device->spki, out->fingerprint);
    }
    if (result == LATCHET_MCU_OK) {
        result = latchet_mcu_claim_code(device->spki, s->peer, out->code);
    }
    latchet_mcu_close(s);
    return result;
}

/* Names come from the network and end up in logs: printable ASCII only. */
static int name_valid(const uint8_t *name, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (name[i] <= 0x20 || name[i] >= 0x7f) {
            return 0;
        }
    }
    return len > 0;
}

static latchet_mcu_error open_session(latchet_mcu_session *s, latchet_mcu_device *device,
                                      const latchet_mcu_io *io, const uint8_t *request, size_t len)
{
    latchet_mcu_error result;

    /* Nothing is sent to a gateway before the device knows its key. */
    if (!device->has_gateway) {
        return LATCHET_MCU_ERR_NOT_ENROLLED;
    }
    result = start(s, device, io);
    if (result == LATCHET_MCU_OK) {
        result = send_request(s, request, len);
    }
    if (result != LATCHET_MCU_OK) {
        latchet_mcu_close(s);
    }
    return result;
}

latchet_mcu_error latchet_mcu_dial(latchet_mcu_session *s, latchet_mcu_device *device,
                                   const latchet_mcu_io *io, const char *target, uint16_t port)
{
    uint8_t request[5 + LATCHET_MCU_TARGET_MAX];
    size_t len = 0;
    latchet_mcu_error result;

    if (s == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    s->state = STATE_CLOSED;
    if (device == NULL || device->cert_len == 0 || io == NULL || io->send == NULL ||
        io->recv == NULL || target == NULL || port == 0) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    while (len <= LATCHET_MCU_TARGET_MAX && target[len] != '\0') {
        len++;
    }
    if (len > LATCHET_MCU_TARGET_MAX || !name_valid((const uint8_t *) target, len)) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    request[0] = VERSION;
    request[1] = KIND_DIAL;
    request[2] = (uint8_t) (port >> 8);
    request[3] = (uint8_t) port;
    request[4] = (uint8_t) len;
    memcpy(request + 5, target, len);

    result = open_session(s, device, io, request, 5 + len);
    if (result != LATCHET_MCU_OK) {
        return result;
    }
    set_deadline(s, LATCHET_MCU_DIAL_TIMEOUT_MS);
    result = read_answer(s, 1);
    if (result == LATCHET_MCU_AGAIN) {
        result = LATCHET_MCU_ERR_TIMEOUT;
    }
    if (result == LATCHET_MCU_OK) {
        result = status_error(s->answer[0]);
    }
    if (result != LATCHET_MCU_OK) {
        latchet_mcu_close(s);
    }
    return result;
}

latchet_mcu_error latchet_mcu_accept(latchet_mcu_session *s, latchet_mcu_device *device,
                                     const latchet_mcu_io *io, uint16_t port)
{
    uint8_t request[4];
    latchet_mcu_error result;

    if (s == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    s->state = STATE_CLOSED;
    if (device == NULL || device->cert_len == 0 || io == NULL || io->send == NULL ||
        io->recv == NULL || port == 0) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    request[0] = VERSION;
    request[1] = KIND_ACCEPT;
    request[2] = (uint8_t) (port >> 8);
    request[3] = (uint8_t) port;
    result = open_session(s, device, io, request, sizeof(request));
    if (result == LATCHET_MCU_OK) {
        s->state = STATE_ACCEPTING;
    }
    return result;
}

latchet_mcu_error latchet_mcu_accept_wait(latchet_mcu_session *s,
                                          char peer[LATCHET_MCU_NAME_SIZE], uint32_t timeout_ms)
{
    latchet_mcu_error result;
    size_t len;

    if (s == NULL || s->state != STATE_ACCEPTING || peer == NULL) {
        return LATCHET_MCU_ERR_ARGUMENT;
    }
    peer[0] = '\0';
    s->state = STATE_STREAM;
    set_deadline(s, timeout_ms);
    result = read_answer(s, 1);
    if (result == LATCHET_MCU_OK) {
        result = status_error(s->answer[0]);
    }
    if (result == LATCHET_MCU_OK) {
        result = read_answer(s, 2);
    }
    if (result == LATCHET_MCU_OK) {
        len = s->answer[1];
        result = read_answer(s, 2 + len);
        if (result == LATCHET_MCU_OK) {
            if (!name_valid(s->answer + 2, len)) {
                result = LATCHET_MCU_ERR_PROTOCOL;
            } else {
                memcpy(peer, s->answer + 2, len);
                peer[len] = '\0';
                return LATCHET_MCU_OK;
            }
        }
    }
    if (result == LATCHET_MCU_AGAIN) {
        s->state = STATE_ACCEPTING;
    } else {
        latchet_mcu_close(s);
    }
    return result;
}

const char *latchet_mcu_strerror(latchet_mcu_error error)
{
    switch (error) {
    case LATCHET_MCU_OK:
        return "no error";
    case LATCHET_MCU_AGAIN:
        return "nothing yet; try again";
    case LATCHET_MCU_END:
        return "the other side finished sending";
    case LATCHET_MCU_ERR_ARGUMENT:
        return "a value passed to the library is not allowed; check names, ports and pointers";
    case LATCHET_MCU_ERR_RANDOM:
        return "the random source failed; check the hardware generator";
    case LATCHET_MCU_ERR_KEY:
        return "the stored device key cannot be used; erase it and enroll again";
    case LATCHET_MCU_ERR_CRYPTO:
        return "the TLS library could not start; check free memory";
    case LATCHET_MCU_ERR_IO:
        return "the connection failed; check the network and the gateway address";
    case LATCHET_MCU_ERR_TIMEOUT:
        return "the gateway did not answer in time; try again";
    case LATCHET_MCU_ERR_TLS:
        return "the TLS connection failed; check that the address is a device listener";
    case LATCHET_MCU_ERR_GATEWAY_KEY:
        return "the gateway key is not the pinned one; do not trust this gateway";
    case LATCHET_MCU_ERR_ALPN:
        return "this server is not a device listener; check the gateway address";
    case LATCHET_MCU_ERR_REFUSED:
        return "the gateway refused this device; open claim mode or enroll again";
    case LATCHET_MCU_ERR_CLOSED:
        return "the gateway closed the session; try again later";
    case LATCHET_MCU_ERR_TRUNCATED:
        return "the connection was cut before the stream ended; do not treat the data as complete";
    case LATCHET_MCU_ERR_PROTOCOL:
        return "the gateway sent an unexpected answer; check that versions match";
    case LATCHET_MCU_ERR_NOT_ENROLLED:
        return "this device has no gateway key; enroll it first";
    case LATCHET_MCU_ERR_STORE:
        return "the gateway key could not be saved; check protected storage";
    case LATCHET_MCU_ERR_DENIED:
        return "the policy does not allow this connection; ask an administrator";
    case LATCHET_MCU_ERR_NOT_PUBLISHED:
        return "the port is not published; check the port number";
    case LATCHET_MCU_ERR_UNREACHABLE:
        return "the target cannot be reached; check that it is online";
    case LATCHET_MCU_ERR_UNSUPPORTED:
        return "the gateway does not support this request; check that versions match";
    }
    return "unknown error";
}
