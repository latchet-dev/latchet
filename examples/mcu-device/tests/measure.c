/*
 * Peak heap and stack of one session, against a running gateway.
 *
 *   measure STATE_DIR PORT claim|dial|accept
 *
 * Heap is every byte mbedTLS asks for through its calloc hook. Stack is how
 * far a thread wrote into a stack filled with a pattern, less what the same
 * thread uses to do nothing. dial sends and receives 16 KiB.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "latchet_mcu.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/platform.h>
#include <psa/crypto.h>

#define STACK_SIZE (256 * 1024)
#define PATTERN 0xa5

static size_t heap_now, heap_peak;

static void *counting_calloc(size_t count, size_t size)
{
    /* A header in front keeps the size for free, without losing alignment. */
    size_t *block = calloc(1, count * size + 16);

    if (block == NULL) {
        return NULL;
    }
    block[0] = count * size;
    heap_now += count * size;
    if (heap_now > heap_peak) {
        heap_peak = heap_now;
    }
    return (char *) block + 16;
}

static void counting_free(void *p)
{
    if (p != NULL) {
        size_t *block = (size_t *) (void *) ((char *) p - 16);

        heap_now -= block[0];
        free(block);
    }
}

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
    return getrandom(buf, len, 0) == (ssize_t) len ? 0 : -1;
}

static uint32_t now_ms(void *ctx)
{
    struct timespec ts;

    (void) ctx;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t) (ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static int save_key(void *ctx, const uint8_t spki[LATCHET_MCU_SPKI_LEN])
{
    (void) ctx;
    (void) spki;
    return 0;
}

static int io_send(void *ctx, const uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    ssize_t n;

    (void) timeout_ms;
    n = send(*(int *) ctx, buf, len, MSG_NOSIGNAL);
    return n < 0 ? LATCHET_MCU_IO_ERROR : (int) n;
}

static int io_recv(void *ctx, uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    struct pollfd p = {*(int *) ctx, POLLIN, 0};
    ssize_t n;

    if (poll(&p, 1, timeout_ms > 30000 ? 30000 : (int) timeout_ms) == 0) {
        return LATCHET_MCU_IO_AGAIN;
    }
    n = recv(p.fd, buf, len, 0);
    return n < 0 ? LATCHET_MCU_IO_ERROR : (int) n;
}

static uint8_t key[LATCHET_MCU_KEY_LEN], pin[LATCHET_MCU_SPKI_LEN];
static int fd;
static const char *operation;
static size_t init_peak, session_peak;
static latchet_mcu_device device;
static latchet_mcu_session session;

static latchet_mcu_error run_session(void)
{
    static uint8_t buf[4096];
    const latchet_mcu_platform platform = {NULL, fill_random, now_ms, save_key};
    const latchet_mcu_io io = {&fd, io_send, io_recv};
    latchet_mcu_claim_result result;
    latchet_mcu_error error;
    char peer[LATCHET_MCU_NAME_SIZE];
    size_t done, n;

    error = latchet_mcu_device_init(&device, &platform, key, pin);
    if (error != LATCHET_MCU_OK) {
        return error;
    }
    init_peak = heap_peak;
    heap_peak = heap_now;
    if (strcmp(operation, "claim") == 0) {
        error = latchet_mcu_claim(&session, &device, &io, &result);
    } else {
        if (strcmp(operation, "dial") == 0) {
            error = latchet_mcu_dial(&session, &device, &io, "nas", 8080);
            for (done = 0; error == LATCHET_MCU_OK && done < 16384; done += n) {
                error = latchet_mcu_write(&session, buf, sizeof(buf), &n, 30000);
            }
            if (error == LATCHET_MCU_OK) {
                error = latchet_mcu_shutdown(&session, 30000);
            }
        } else {
            error = latchet_mcu_accept(&session, &device, &io, 22);
            if (error == LATCHET_MCU_OK) {
                error = latchet_mcu_accept_wait(&session, peer, 30000);
            }
        }
        while (error == LATCHET_MCU_OK) {
            error = latchet_mcu_read(&session, buf, sizeof(buf), &n, 30000);
        }
        if (error == LATCHET_MCU_END) {
            error = LATCHET_MCU_OK;
        }
        latchet_mcu_close(&session);
    }
    session_peak = heap_peak;
    return error;
}

static void *thread_main(void *arg)
{
    if (arg != NULL) {
        *(latchet_mcu_error *) arg = run_session();
    }
    return NULL;
}

static size_t stack_used(latchet_mcu_error *result)
{
    pthread_attr_t attr;
    pthread_t thread;
    size_t i;
    uint8_t *stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (stack == MAP_FAILED) {
        exit(1);
    }
    memset(stack, PATTERN, STACK_SIZE);
    pthread_attr_init(&attr);
    pthread_attr_setstack(&attr, stack, STACK_SIZE);
    if (pthread_create(&thread, &attr, thread_main, result) != 0) {
        exit(1);
    }
    pthread_join(thread, NULL);
    for (i = 0; i < STACK_SIZE && stack[i] == PATTERN; i++) {
    }
    munmap(stack, STACK_SIZE);
    return STACK_SIZE - i;
}

static void load(const char *dir, const char *name, uint8_t *out, size_t len)
{
    char path[4096];
    FILE *file;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    file = fopen(path, "rb");
    if (file == NULL || fread(out, 1, len, file) != len) {
        fprintf(stderr, "cannot read %s\n", path);
        exit(1);
    }
    fclose(file);
}

int main(int argc, char **argv)
{
    struct sockaddr_in address;
    latchet_mcu_error error = LATCHET_MCU_OK;
    size_t idle, used;

    if (argc != 4) {
        return 1;
    }
    operation = argv[3];
    load(argv[1], "device.key", key, sizeof(key));
    load(argv[1], "gateway.spki", pin, sizeof(pin));
    mbedtls_platform_set_calloc_free(counting_calloc, counting_free);

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t) atoi(argv[2]));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *) &address, sizeof(address)) != 0) {
        return 1;
    }
    idle = stack_used(NULL);
    used = stack_used(&error);
    close(fd);
    if (error != LATCHET_MCU_OK) {
        fprintf(stderr, "error: %s\n", latchet_mcu_strerror(error));
        return 1;
    }
    printf("%s: stack %zu bytes, heap peak %zu bytes (device_init %zu, held after %zu); "
           "device %zu + session %zu bytes of caller memory\n",
           operation, used - idle, session_peak, init_peak, heap_now, sizeof(device),
           sizeof(session));
    return 0;
}
