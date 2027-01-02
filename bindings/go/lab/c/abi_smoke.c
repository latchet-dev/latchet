/*
 * Calls the C ABI with malformed arguments and prints one JSON line.
 *
 * The Go SDK scenario builds this program for the host architecture and for
 * arm64 under qemu. It proves the ABI reports a caller mistake as an error
 * instead of crashing, and that the archive links and runs on both
 * architectures.
 *
 * Usage: abi_smoke
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "latchet.h"

static int failures = 0;

static void expect(const char *what, int32_t status, int32_t expected) {
    if (status != expected) {
        printf("FAIL %s: status %d, expected %d\n", what, status, expected);
        failures++;
    }
}

/* Checks that a failed call handed back an error with the given code. */
static void expect_code(const char *what, char **error, const char *code) {
    char needle[96];
    snprintf(needle, sizeof(needle), "\"code\":\"%s\"", code);
    if (*error == NULL || strstr(*error, needle) == NULL) {
        printf("FAIL %s: the error is %s, expected the code %s\n", what,
               *error == NULL ? "missing" : *error, code);
        failures++;
    }
    latchet_string_free(*error);
    *error = NULL;
}

int main(void) {
    latchet_node node = 0;
    latchet_listener listener = 0;
    latchet_service service = 0;
    latchet_stream stream = 0;
    latchet_udp_listener udp_listener = 0;
    latchet_udp_socket udp_socket = 0;
    int32_t descriptor = -1;
    char *json = NULL;
    char *error = NULL;
    uint16_t port = 0;
    uint8_t datagram[LATCHET_UDP_MAX_PAYLOAD];
    size_t datagram_length = 0;
    int32_t datagram_ended = 0;

    printf("version: %s\n", latchet_version());

    /* The library that is linked speaks the ABI this program was built for. */
    if (latchet_abi_version() != LATCHET_ABI_VERSION) {
        printf("FAIL the library has ABI version %u, the header %u\n",
               (unsigned)latchet_abi_version(), (unsigned)LATCHET_ABI_VERSION);
        failures++;
    }

    /* Null out parameters and handles this library never returned. */
    expect("dial with an invalid handle",
           latchet_dial(12345, "db", 5432, 100, &stream, &descriptor, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("dial with an invalid handle", &error, "invalid_argument");
    expect("dial without a stream handle and without an error slot",
           latchet_dial(12345, "db", 5432, 100, NULL, &descriptor, NULL),
           LATCHET_INVALID_ARGUMENT);
    expect("dial with a null descriptor",
           latchet_dial(12345, "db", 5432, 100, &stream, NULL, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("dial with a null descriptor", &error, "invalid_argument");
    expect("listen with a null out parameter",
           latchet_listen(12345, 8000, 100, NULL, &error), LATCHET_INVALID_ARGUMENT);
    expect_code("listen with a null out parameter", &error, "invalid_argument");
    expect("accept with an invalid listener",
           latchet_accept(99, 100, &stream, &descriptor, &json, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("accept with an invalid listener", &error, "invalid_argument");
    expect("wait on a stream that was never returned",
           latchet_stream_wait_closed(99, 100, &error), LATCHET_INVALID_ARGUMENT);
    expect_code("wait on a stream that was never returned", &error, "invalid_argument");
    expect("end of a stream that was never returned",
           latchet_stream_end(99, &error), LATCHET_INVALID_ARGUMENT);
    expect_code("end of a stream that was never returned", &error, "invalid_argument");

    /* Options: null, without a size, without a state location, unknown flag. */
    latchet_options options = {0};
    options.size = sizeof(options);
    options.timeout_ms = 100;
    expect("up with null options", latchet_up(NULL, &node, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("up with null options", &error, "invalid_argument");
    expect("up with a null out parameter", latchet_up(&options, NULL, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("up with a null out parameter", &error, "invalid_argument");
    expect("up without a state directory or the ephemeral flag",
           latchet_up(&options, &node, &error), LATCHET_INVALID_ARGUMENT);
    if (error == NULL ||
        strstr(error, "Pass a state directory, or choose ephemeral explicitly.") == NULL) {
        printf("FAIL the missing state location carried no hint: %s\n",
               error == NULL ? "missing" : error);
        failures++;
    }
    latchet_string_free(error);
    error = NULL;
    options.state_dir = "/tmp/latchet-abi-smoke";
    options.flags = 0x4000;
    expect("up with an unknown flag", latchet_up(&options, &node, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("up with an unknown flag", &error, "invalid_argument");
    options.flags = 0;
    options.size = 0;
    expect("up with options whose size was never set",
           latchet_up(&options, &node, &error), LATCHET_INVALID_ARGUMENT);
    expect_code("up with options whose size was never set", &error, "invalid_argument");

    expect("mint with tags that are not JSON",
           latchet_mint_join_token(1, "not json", 60, 1, 100, &json, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("mint with tags that are not JSON", &error, "invalid_argument");
    expect("expose with a null address",
           latchet_expose(1, 80, NULL, 100, &service, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("expose with a null address", &error, "invalid_argument");
    expect("forward with a null out parameter",
           latchet_forward(1, 0, "db", 5432, 100, NULL, &port, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("forward with a null out parameter", &error, "invalid_argument");

    /* UDP: the same malformed-call contract, the same datagram limit. */
    expect("bind_udp with an invalid handle",
           latchet_bind_udp(12345, 5353, 100, &udp_listener, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("bind_udp with an invalid handle", &error, "invalid_argument");
    expect("bind_udp with a null out parameter",
           latchet_bind_udp(12345, 5353, 100, NULL, &error), LATCHET_INVALID_ARGUMENT);
    expect_code("bind_udp with a null out parameter", &error, "invalid_argument");
    expect("dial_udp with an invalid handle",
           latchet_dial_udp(12345, "db", 5353, 100, &udp_socket, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("dial_udp with an invalid handle", &error, "invalid_argument");
    expect("udp_recv_from with an invalid listener",
           latchet_udp_recv_from(99, datagram, sizeof(datagram), 100,
                                &datagram_length, &json, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("udp_recv_from with an invalid listener", &error, "invalid_argument");
    expect("udp_recv with an invalid association",
           latchet_udp_recv(99, datagram, sizeof(datagram), 100, &datagram_length,
                           &datagram_ended, &error),
           LATCHET_INVALID_ARGUMENT);
    expect_code("udp_recv with an invalid association", &error, "invalid_argument");
    /* The refusal carries the code the other SDKs report for the same mistake. */
    expect("udp_send with an oversized payload",
           latchet_udp_send(99, datagram, LATCHET_UDP_MAX_PAYLOAD + 1, &error),
           LATCHET_ERROR);
    expect_code("udp_send with an oversized payload", &error, "frame_too_large");

    /* A string without a NUL inside the documented cap is refused. */
    size_t oversized = 70 * 1024;
    char *long_text = malloc(oversized);
    if (long_text == NULL) {
        printf("FAIL allocation\n");
        failures++;
    } else {
        memset(long_text, 'a', oversized - 1);
        long_text[oversized - 1] = '\0';
        expect("mint with an oversized string",
               latchet_mint_join_token(1, long_text, 60, 1, 100, &json, &error),
               LATCHET_INVALID_ARGUMENT);
        free(long_text);
    }

    /* The failure carries an error object the caller can read and release. */
    if (error == NULL) {
        printf("FAIL the failure carried no error object\n");
        failures++;
    } else {
        if (strstr(error, "\"code\"") == NULL || strstr(error, "\"hint\"") == NULL) {
            printf("FAIL the error object is not {code,message,hint}: %s\n", error);
            failures++;
        }
        printf("error: %s\n", error);
        latchet_string_free(error);
        error = NULL;
    }

    /* Null and stale strings and handles are ignored. */
    latchet_string_free(NULL);
    latchet_node_free(0);
    latchet_node_free(UINT64_MAX);
    latchet_listener_free(listener);
    latchet_service_free(service);
    latchet_stream_free(stream);
    latchet_stream_free(UINT64_MAX);
    latchet_udp_listener_free(udp_listener);
    latchet_udp_socket_free(udp_socket);

    printf("{\"event\":\"abi-smoke\",\"failures\":%d}\n", failures);
    return failures == 0 ? 0 : 1;
}
