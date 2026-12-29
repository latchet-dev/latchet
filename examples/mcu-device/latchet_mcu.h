/*
 * Client for the Latchet MCU gateway device link (docs/spec/mcu-gateway.md).
 *
 * Plain C on mbedTLS 3.6. No threads, no globals and no heap use beyond what
 * mbedTLS does. The caller owns the TCP connection, the random source, the
 * clock and the storage for the two keys.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef LATCHET_MCU_H
#define LATCHET_MCU_H

#include <stddef.h>
#include <stdint.h>

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#define LATCHET_MCU_KEY_LEN 32    /* the private key, a P-256 scalar */
#define LATCHET_MCU_SPKI_LEN 91   /* a P-256 SubjectPublicKeyInfo in DER */
#define LATCHET_MCU_CODE_SIZE 20  /* "ABCD-EFGH-JKLM-NPQR" and the NUL */
#define LATCHET_MCU_NAME_SIZE 256 /* a node name and the NUL */
#define LATCHET_MCU_TARGET_MAX 253
#define LATCHET_MCU_RECORD_MAX 4096  /* plaintext in one record sent */
#define LATCHET_MCU_CERT_MAX 512  /* room for the device's own certificate */

#define LATCHET_MCU_HANDSHAKE_TIMEOUT_MS 10000u
#define LATCHET_MCU_DIAL_TIMEOUT_MS 30000u
/* A device sends claim at most once in this interval. */
#define LATCHET_MCU_CLAIM_INTERVAL_MS 5000u
#define LATCHET_MCU_FOREVER UINT32_MAX

typedef enum {
    LATCHET_MCU_OK = 0,
    LATCHET_MCU_AGAIN,             /* nothing within the timeout; call again */
    LATCHET_MCU_END,               /* the other side finished sending */
    LATCHET_MCU_ERR_ARGUMENT,
    LATCHET_MCU_ERR_RANDOM,
    LATCHET_MCU_ERR_KEY,           /* the stored private key is unusable */
    LATCHET_MCU_ERR_CRYPTO,        /* mbedTLS setup failed, often out of memory */
    LATCHET_MCU_ERR_IO,
    LATCHET_MCU_ERR_TIMEOUT,
    LATCHET_MCU_ERR_TLS,           /* the handshake or a record was bad */
    LATCHET_MCU_ERR_GATEWAY_KEY,   /* the gateway is not the pinned one */
    LATCHET_MCU_ERR_ALPN,
    LATCHET_MCU_ERR_REFUSED,       /* the gateway sent a TLS alert */
    LATCHET_MCU_ERR_CLOSED,        /* the gateway closed without an answer */
    LATCHET_MCU_ERR_TRUNCATED,     /* TCP ended in the middle of a stream */
    LATCHET_MCU_ERR_PROTOCOL,      /* the answer does not follow the spec */
    LATCHET_MCU_ERR_NOT_ENROLLED,  /* no pinned gateway key; claim first */
    LATCHET_MCU_ERR_STORE,         /* the gateway key could not be saved */
    LATCHET_MCU_ERR_DENIED,        /* status 0x01 */
    LATCHET_MCU_ERR_NOT_PUBLISHED, /* status 0x02 */
    LATCHET_MCU_ERR_UNREACHABLE,   /* status 0x03 */
    LATCHET_MCU_ERR_UNSUPPORTED    /* status 0x04 and above */
} latchet_mcu_error;

/*
 * A connected TCP socket. Both calls wait at most timeout_ms (0: do not wait,
 * LATCHET_MCU_FOREVER: no limit) and may move fewer bytes than asked. They
 * return the number of bytes moved, or one of the values below. recv returns 0
 * at end of file.
 */
#define LATCHET_MCU_IO_AGAIN (-1)
#define LATCHET_MCU_IO_ERROR (-2)
typedef struct {
    void *ctx;
    int (*send)(void *ctx, const uint8_t *buf, size_t len, uint32_t timeout_ms);
    int (*recv)(void *ctx, uint8_t *buf, size_t len, uint32_t timeout_ms);
} latchet_mcu_io;

typedef struct {
    void *ctx;
    /* A hardware or hardware-seeded secure generator. Returns 0 on success. */
    int (*random)(void *ctx, unsigned char *buf, size_t len);
    /* Milliseconds from any starting point; may wrap. */
    uint32_t (*now_ms)(void *ctx);
    /* Writes the gateway key to protected storage. Returns 0 on success. */
    int (*save_gateway_key)(void *ctx, const uint8_t spki[LATCHET_MCU_SPKI_LEN]);
} latchet_mcu_platform;

/* Filled by latchet_mcu_device_init. It holds the private key: wipe it with
 * latchet_mcu_device_wipe when it is no longer needed. */
typedef struct {
    latchet_mcu_platform platform;
    uint8_t key[LATCHET_MCU_KEY_LEN];
    uint8_t spki[LATCHET_MCU_SPKI_LEN];
    uint8_t gateway[LATCHET_MCU_SPKI_LEN];
    int has_gateway;
    uint8_t cert[LATCHET_MCU_CERT_MAX];
    size_t cert_len;
} latchet_mcu_device;

/* One TLS session. The fields are private. */
typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt own_cert;
    mbedtls_x509_crt no_ca;
    mbedtls_pk_context key;
    latchet_mcu_device *device;
    latchet_mcu_io io;
    uint8_t peer[LATCHET_MCU_SPKI_LEN];
    uint32_t deadline_start;
    uint32_t deadline_len;
    int peer_seen;
    int peer_rejected;
    int state;
    uint8_t answer[2 + LATCHET_MCU_NAME_SIZE];
    size_t answer_len;
} latchet_mcu_session;

typedef enum {
    LATCHET_MCU_CLAIM_APPROVED = 0,
    LATCHET_MCU_CLAIM_PENDING = 1,
    LATCHET_MCU_CLAIM_LIST_FULL = 3
} latchet_mcu_claim_status;

typedef struct {
    latchet_mcu_claim_status status;
    char code[LATCHET_MCU_CODE_SIZE];        /* show this to the person */
    char fingerprint[LATCHET_MCU_CODE_SIZE]; /* of the device key */
} latchet_mcu_claim_result;

/* Makes a new device key on first boot. Store it in protected storage. */
latchet_mcu_error latchet_mcu_key_create(const latchet_mcu_platform *platform,
                                         uint8_t key[LATCHET_MCU_KEY_LEN]);

/* gateway is the pinned or provisioned gateway key, or NULL if there is none. */
latchet_mcu_error latchet_mcu_device_init(latchet_mcu_device *device,
                                          const latchet_mcu_platform *platform,
                                          const uint8_t key[LATCHET_MCU_KEY_LEN],
                                          const uint8_t *gateway);
void latchet_mcu_device_wipe(latchet_mcu_device *device);

latchet_mcu_error latchet_mcu_fingerprint(const uint8_t spki[LATCHET_MCU_SPKI_LEN],
                                          char out[LATCHET_MCU_CODE_SIZE]);
latchet_mcu_error latchet_mcu_claim_code(const uint8_t device_spki[LATCHET_MCU_SPKI_LEN],
                                         const uint8_t gateway_spki[LATCHET_MCU_SPKI_LEN],
                                         char out[LATCHET_MCU_CODE_SIZE]);

/*
 * claim, dial and accept each start one session on a newly connected socket.
 * A device without a gateway key can only claim; claim saves the key of the
 * first gateway that completes a handshake, before the device shows its own.
 * Call claim at most once every LATCHET_MCU_CLAIM_INTERVAL_MS.
 * claim is complete when it returns. After a successful dial or accept the
 * caller reads and writes the stream and then calls latchet_mcu_close; after a
 * failure the session is already closed and only the socket remains to close.
 */
latchet_mcu_error latchet_mcu_claim(latchet_mcu_session *session, latchet_mcu_device *device,
                                    const latchet_mcu_io *io, latchet_mcu_claim_result *result);
latchet_mcu_error latchet_mcu_dial(latchet_mcu_session *session, latchet_mcu_device *device,
                                   const latchet_mcu_io *io, const char *target, uint16_t port);
latchet_mcu_error latchet_mcu_accept(latchet_mcu_session *session, latchet_mcu_device *device,
                                     const latchet_mcu_io *io, uint16_t port);
/* Waits for the inbound stream. LATCHET_MCU_AGAIN leaves the session open. */
latchet_mcu_error latchet_mcu_accept_wait(latchet_mcu_session *session,
                                          char peer[LATCHET_MCU_NAME_SIZE],
                                          uint32_t timeout_ms);

/* Returns OK with *n > 0, AGAIN, END or an error. */
latchet_mcu_error latchet_mcu_read(latchet_mcu_session *session, uint8_t *buf, size_t len,
                                   size_t *n, uint32_t timeout_ms);
/* Sends up to one record. After AGAIN, call again with the same buf and len. */
latchet_mcu_error latchet_mcu_write(latchet_mcu_session *session, const uint8_t *buf, size_t len,
                                    size_t *n, uint32_t timeout_ms);
/* True if latchet_mcu_read can make progress without the socket being readable. */
int latchet_mcu_buffered(const latchet_mcu_session *session);
/* Ends the sending direction. Reading still works. AGAIN: call again. */
latchet_mcu_error latchet_mcu_shutdown(latchet_mcu_session *session, uint32_t timeout_ms);
void latchet_mcu_close(latchet_mcu_session *session);

const char *latchet_mcu_strerror(latchet_mcu_error error);

#endif
