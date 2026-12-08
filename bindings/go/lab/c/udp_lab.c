/*
 * The C ABI UDP driver the lab scenario uses.
 *
 * It joins the network from LATCHET_JOIN and either publishes a UDP echo port or
 * sends datagrams to another member's published port, printing one JSON line per
 * step. The echo server also checks the two mistakes the ABI reports instead of
 * letting UDP loss hide them: a payload over the protocol limit and a reply to a
 * peer that has no association.
 *
 * Usage:
 *   udp_lab echo --port 9210 [--name cudp] [--seconds 300]
 *   udp_lab dial --target rustudp --port 9202 [--name cudpcli]
 *                [--oversize] [--unpublished PORT]
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "latchet.h"

#define PAYLOAD "latchet-udp-ping"

static const char *mode = NULL;
static const char *name = NULL;
static const char *target = NULL;
static uint16_t port = 0;
static uint16_t unpublished = 0;
static int seconds = 300;
static int oversize = 0;

static void emit(const char *event, const char *extra) {
    if (extra == NULL || extra[0] == '\0') {
        printf("{\"event\":\"%s\"}\n", event);
    } else {
        printf("{\"event\":\"%s\",%s}\n", event, extra);
    }
    fflush(stdout);
}

/* The error object of the last call that was given err(). */
static char *last_error = NULL;

/* The out_error argument for the next call; the previous object is released. */
static char **err(void) {
    latchet_string_free(last_error);
    last_error = NULL;
    return &last_error;
}

/* Takes the error object of the last call; the caller releases it. */
static char *take_error(void) {
    char *error = last_error;
    last_error = NULL;
    return error;
}

static void emit_error(const char *event, const char *stage) {
    char *error = take_error();
    printf("{\"event\":\"%s\",\"stage\":\"%s\",\"error\":%s}\n", event,
           stage, error == NULL ? "null" : error);
    fflush(stdout);
    latchet_string_free(error);
}

/* The error code of the last failure, or an empty string. */
static void error_code(char *buffer, size_t capacity) {
    char *error = take_error();
    buffer[0] = '\0';
    if (error != NULL) {
        const char *marker = strstr(error, "\"code\":\"");
        if (marker != NULL) {
            marker += strlen("\"code\":\"");
            size_t length = strcspn(marker, "\"");
            if (length < capacity) {
                memcpy(buffer, marker, length);
                buffer[length] = '\0';
            }
        }
    }
    latchet_string_free(error);
}

/* Copies the key field out of the peer JSON a receive returned. */
static int peer_key(const char *peer_json, char *buffer, size_t capacity) {
    const char *marker = strstr(peer_json, "\"key\":\"");
    if (marker == NULL) {
        return 0;
    }
    marker += strlen("\"key\":\"");
    size_t length = strcspn(marker, "\"");
    if (length == 0 || length >= capacity) {
        return 0;
    }
    memcpy(buffer, marker, length);
    buffer[length] = '\0';
    return 1;
}

static void parse(int argc, char **argv) {
    int index;
    for (index = 1; index < argc; index++) {
        const char *arg = argv[index];
        const char *value = index + 1 < argc ? argv[index + 1] : NULL;
        if (strcmp(arg, "echo") == 0 || strcmp(arg, "dial") == 0) {
            mode = arg;
        } else if (strcmp(arg, "--name") == 0 && value != NULL) {
            name = value;
            index++;
        } else if (strcmp(arg, "--target") == 0 && value != NULL) {
            target = value;
            index++;
        } else if (strcmp(arg, "--port") == 0 && value != NULL) {
            port = (uint16_t)atoi(value);
            index++;
        } else if (strcmp(arg, "--unpublished") == 0 && value != NULL) {
            unpublished = (uint16_t)atoi(value);
            index++;
        } else if (strcmp(arg, "--seconds") == 0 && value != NULL) {
            seconds = atoi(value);
            index++;
        } else if (strcmp(arg, "--oversize") == 0) {
            oversize = 1;
        } else {
            fprintf(stderr, "udp_lab: unknown argument %s\n", arg);
            exit(2);
        }
    }
    if (mode == NULL || port == 0) {
        fprintf(stderr, "udp_lab: pass echo|dial and --port\n");
        exit(2);
    }
}

static latchet_node start_node(void) {
    latchet_node node = 0;
    if (latchet_abi_version() != LATCHET_ABI_VERSION) {
        fprintf(stderr, "udp_lab: the library and the header disagree on the ABI version\n");
        exit(1);
    }
    latchet_options options = {0};
    options.size = sizeof(options);
    options.flags = LATCHET_FLAG_EPHEMERAL;
    options.name = name;
    options.timeout_ms = 120000;
    /* A node that could not be handed over must not be started at all. */
    if (latchet_up(&options, NULL, err()) != LATCHET_INVALID_ARGUMENT) {
        emit_error("error", "up-null-out");
        exit(1);
    }
    /* Without a state directory or the ephemeral flag there is no node. */
    latchet_options nowhere = {0};
    nowhere.size = sizeof(nowhere);
    if (latchet_up(&nowhere, &node, err()) != LATCHET_INVALID_ARGUMENT) {
        emit_error("error", "up-no-state");
        exit(1);
    }
    if (latchet_up(&options, &node, err()) != LATCHET_OK) {
        emit_error("error", "up");
        exit(1);
    }
    return node;
}

static void run_echo(latchet_node node) {
    latchet_udp_listener listener = 0;
    /*
     * A null out parameter is refused before the port is published. If the
     * port were published and its handle lost, the bind below would find the
     * port taken.
     */
    if (latchet_bind_udp(node, port, 120000, NULL, err()) != LATCHET_INVALID_ARGUMENT) {
        emit_error("error", "bind-null-out");
        exit(1);
    }
    if (latchet_bind_udp(node, port, 120000, &listener, err()) != LATCHET_OK) {
        emit_error("error", "bind");
        exit(1);
    }
    char extra[128];
    snprintf(extra, sizeof(extra), "\"port\":%u", (unsigned)port);
    emit("udp-listening", extra);
    int checked = 0;
    uint8_t buffer[LATCHET_UDP_MAX_PAYLOAD];
    time_t deadline = time(NULL) + seconds;
    while (time(NULL) < deadline) {
        size_t length = 0;
        char *peer_json = NULL;
        int32_t status = latchet_udp_recv_from(listener, buffer, sizeof(buffer),
                                              30000, &length, &peer_json, err());
        if (status != LATCHET_OK) {
            if (status == LATCHET_TIMEOUT) {
                continue;
            }
            latchet_string_free(peer_json);
            emit_error("recv-error", "recv_from");
            break;
        }
        char key[80];
        if (!peer_key(peer_json, key, sizeof(key))) {
            emit("recv-error", "\"error\":\"the peer object has no key\"");
            latchet_string_free(peer_json);
            break;
        }
        snprintf(extra, sizeof(extra), "\"bytes\":%zu", length);
        emit("udp-received", extra);
        if (!checked) {
            checked = 1;
            /* A reply to a peer that has not written here has no association. */
            const char *absent =
                "6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a";
            char code[64];
            latchet_udp_send_to(listener, absent, (const uint8_t *)PAYLOAD,
                               strlen(PAYLOAD), err());
            error_code(code, sizeof(code));
            snprintf(extra, sizeof(extra), "\"code\":\"%s\"", code);
            emit("udp-unknown-peer", extra);
            /* An oversized payload is a programming mistake, not loss. */
            uint8_t oversized[LATCHET_UDP_MAX_PAYLOAD + 8];
            memset(oversized, 0, sizeof(oversized));
            latchet_udp_send_to(listener, key, oversized, sizeof(oversized), err());
            error_code(code, sizeof(code));
            snprintf(extra, sizeof(extra), "\"code\":\"%s\"", code);
            emit("udp-oversize-sendto", extra);
        }
        if (latchet_udp_send_to(listener, key, buffer, length, err()) != LATCHET_OK) {
            latchet_string_free(peer_json);
            emit_error("send-error", "send_to");
            break;
        }
        latchet_string_free(peer_json);
    }
    latchet_udp_listener_free(listener);
}

static void run_dial(latchet_node node) {
    char code[64];
    if (target == NULL) {
        fprintf(stderr, "udp_lab: dial needs --target\n");
        exit(2);
    }
    if (unpublished != 0) {
        latchet_udp_socket probe = 0;
        latchet_dial_udp(node, target, unpublished, 30000, &probe, err());
        error_code(code, sizeof(code));
        char extra[96];
        snprintf(extra, sizeof(extra), "\"code\":\"%s\"", code);
        emit("udp-unpublished", extra);
        latchet_udp_socket_free(probe);
    }
    latchet_udp_socket socket = 0;
    if (latchet_dial_udp(node, target, port, 60000, &socket, err()) != LATCHET_OK) {
        emit_error("error", "dial_udp");
        exit(1);
    }
    emit("udp-association", "");
    if (oversize) {
        uint8_t oversized[LATCHET_UDP_MAX_PAYLOAD + 8];
        memset(oversized, 0, sizeof(oversized));
        latchet_udp_send(socket, oversized, sizeof(oversized), err());
        error_code(code, sizeof(code));
        char extra[96];
        snprintf(extra, sizeof(extra), "\"code\":\"%s\"", code);
        emit("udp-oversize", extra);
    }
    if (latchet_udp_send(socket, (const uint8_t *)PAYLOAD, strlen(PAYLOAD), err()) !=
        LATCHET_OK) {
        emit_error("error", "send");
        exit(1);
    }
    uint8_t buffer[LATCHET_UDP_MAX_PAYLOAD];
    size_t length = 0;
    int32_t ended = 0;
    int32_t status = latchet_udp_recv(socket, buffer, sizeof(buffer), 15000,
                                     &length, &ended, err());
    int matched = status == LATCHET_OK && ended == 0 && length == strlen(PAYLOAD) &&
                  memcmp(buffer, PAYLOAD, length) == 0;
    char extra[192];
    snprintf(extra, sizeof(extra),
             "\"match\":%s,\"sent_bytes\":%u,\"recv_bytes\":%zu,\"ended\":%d",
             matched ? "true" : "false", (unsigned)strlen(PAYLOAD), length,
             (int)ended);
    emit("udp-done", extra);
    latchet_udp_socket_free(socket);
    if (!matched) {
        exit(1);
    }
    /*
     * The node owns its shutdown. A wait that is too short may time out, but
     * the shutdown carries on, and the second call waits for that same
     * shutdown: it must end with success, never with a second timeout that
     * leaves the node half stopped.
     */
    int32_t first = latchet_shutdown(node, 1, err());
    int32_t second = latchet_shutdown(node, 30000, err());
    snprintf(extra, sizeof(extra), "\"first\":%d,\"second\":%d", (int)first, (int)second);
    emit("shutdown", extra);
    if ((first != LATCHET_OK && first != LATCHET_TIMEOUT) || second != LATCHET_OK) {
        emit_error("error", "shutdown");
        exit(1);
    }
    latchet_node_free(node);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    parse(argc, argv);
    if (strcmp(mode, "echo") == 0) {
        run_echo(start_node());
    } else {
        run_dial(start_node());
    }
    return 0;
}
