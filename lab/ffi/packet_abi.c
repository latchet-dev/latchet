/*
 * Packet-mode C ABI test.
 *
 * The program joins a network through the C ABI, attaches a packet interface
 * with a write callback, and then plays the local operating system: it builds
 * IPv4/TCP and IPv4/UDP packets by hand, feeds them with
 * latchet_packet_input(), and reads the packets the node sends back from the
 * callback. No TUN device is created and the kernel is not involved.
 *
 * What it proves:
 *   - the configuration document has no overlay range, one /16 route for the
 *     local address block and no route per peer;
 *   - a name query sent to the node's resolver is answered with an address
 *     from that block;
 *   - a TCP handshake and a byte round trip to a peer reach a real Latchet
 *     session and come back as packets;
 *   - a UDP datagram round trip does the same;
 *   - a name a route covers is answered with an address from the reserved
 *     mapping range, and a connection to that address reaches the routed
 *     service through the router node;
 *   - malformed and oversized packets are refused without taking the interface
 *     down;
 *   - with a state directory (LATCHET_PACKET_STATE_DIR): the address seed is
 *     random rather than taken from the public node key, and while the
 *     interface is attached the configuration keeps the attached block even
 *     after the device gains an address that overlaps it, without rewriting
 *     node-config.json; after detach a new call chooses again.
 *
 * Usage: packet_abi SUFFIX PEER_NAME ROUTED_NAME [ROUTED_PORT [ROUTED_IP]]
 *   SUFFIX       network suffix, for example latchet.internal
 *   PEER_NAME    a peer node name, for example b
 *   ROUTED_NAME  a host name a route covers, for example http.corp.internal,
 *                or "-" to skip that leg when no router is available
 *   ROUTED_PORT  port on the routed service, default 8080
 *   ROUTED_IP    an address a route covers, for example 10.20.0.6, or "-" to
 *                skip the address leg
 *
 * The join key is read from LATCHET_JOIN. Without LATCHET_PACKET_STATE_DIR the
 * node is ephemeral. With it, the program needs to be root: it adds and removes
 * a dummy interface named pktmove0 to play a phone that moved to a carrier
 * network. The program prints one "NAME ok" or
 * "NAME FAIL: reason" line per check and exits 0 only when all checks passed.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "latchet_packet.h"

#define MAX_PACKET 1500u
#define QUEUE_LEN 128
#define CHECK_TIMEOUT_MS 5000

/* The local application address this program pretends to have. */
static const char *APP_ADDRESS = "192.0.2.10";

static int failures = 0;

static void report(const char *name, int ok) {
    if (ok) {
        printf("%s ok\n", name);
    } else {
        printf("%s FAIL\n", name);
        failures++;
    }
    fflush(stdout);
}

/* --- the packet queue the write callback fills ---------------------------- */

struct packet_queue {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    unsigned char packets[QUEUE_LEN][MAX_PACKET];
    size_t lengths[QUEUE_LEN];
    int head;
    int tail;
    int count;
    long dropped;
};

/* How often the library called a write callback, per interface. */
static long CALLBACKS = 0;
static long SECOND_CALLBACKS = 0;

static int32_t on_packet(void *context, const uint8_t *packet, size_t length) {
    struct packet_queue *queue = context;
    pthread_mutex_lock(&queue->lock);
    CALLBACKS++;
    if (length > MAX_PACKET || queue->count == QUEUE_LEN) {
        queue->dropped++;
        pthread_mutex_unlock(&queue->lock);
        return 1;
    }
    memcpy(queue->packets[queue->tail], packet, length);
    queue->lengths[queue->tail] = length;
    queue->tail = (queue->tail + 1) % QUEUE_LEN;
    queue->count++;
    pthread_cond_signal(&queue->cond);
    pthread_mutex_unlock(&queue->lock);
    return 0;
}

/* The callback of an interface that must never come to exist. */
static int32_t on_second(void *context, const uint8_t *packet, size_t length) {
    (void)context;
    (void)packet;
    (void)length;
    __sync_fetch_and_add(&SECOND_CALLBACKS, 1);
    return 0;
}

static void queue_close(struct packet_queue *queue) {
    pthread_mutex_lock(&queue->lock);
    pthread_cond_broadcast(&queue->cond);
    pthread_mutex_unlock(&queue->lock);
}

/* Waits for one packet. Returns its length, 0 on timeout. */
static size_t queue_take(struct packet_queue *queue, unsigned char *buffer, int timeout_ms) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&queue->lock);
    while (queue->count == 0) {
        if (pthread_cond_timedwait(&queue->cond, &queue->lock, &deadline) == ETIMEDOUT) {
            pthread_mutex_unlock(&queue->lock);
            return 0;
        }
    }
    size_t length = queue->lengths[queue->head];
    memcpy(buffer, queue->packets[queue->head], length);
    queue->head = (queue->head + 1) % QUEUE_LEN;
    queue->count--;
    pthread_mutex_unlock(&queue->lock);
    return length;
}

/* --- packet encoding and decoding ---------------------------------------- */

struct ipv4_view {
    uint32_t src;
    uint32_t dst;
    uint8_t proto;
    const uint8_t *payload;
    size_t payload_len;
};

static uint16_t fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static uint32_t sum16(const uint8_t *data, size_t length) {
    uint32_t sum = 0;
    for (size_t index = 0; index + 1 < length; index += 2) {
        sum += ((uint32_t)data[index] << 8) | data[index + 1];
    }
    if (length & 1u) {
        sum += (uint32_t)data[length - 1] << 8;
    }
    return sum;
}

static int parse_ipv4(const uint8_t *packet, size_t length, struct ipv4_view *view) {
    if (length < 20 || (packet[0] >> 4) != 4) {
        return 0;
    }
    size_t header = (size_t)(packet[0] & 0x0f) * 4;
    if (header < 20 || length < header) {
        return 0;
    }
    size_t total = ((size_t)packet[2] << 8) | packet[3];
    if (total < header || total > length) {
        return 0;
    }
    memcpy(&view->src, &packet[12], 4);
    memcpy(&view->dst, &packet[16], 4);
    view->proto = packet[9];
    view->payload = packet + header;
    view->payload_len = total - header;
    return 1;
}

static size_t build_ipv4(uint8_t *out, uint32_t src, uint32_t dst, uint8_t proto,
                         const uint8_t *payload, size_t payload_len, uint16_t id) {
    size_t total = 20 + payload_len;
    memset(out, 0, 20);
    out[0] = 0x45;
    out[1] = 0;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)(total & 0xff);
    out[4] = (uint8_t)(id >> 8);
    out[5] = (uint8_t)(id & 0xff);
    out[6] = 0x40; /* do not fragment */
    out[7] = 0;
    out[8] = 64;
    out[9] = proto;
    memcpy(&out[12], &src, 4);
    memcpy(&out[16], &dst, 4);
    uint16_t check = fold(sum16(out, 20));
    out[10] = (uint8_t)(check >> 8);
    out[11] = (uint8_t)(check & 0xff);
    memmove(out + 20, payload, payload_len);
    return total;
}

static size_t build_tcp(uint8_t *segment, uint16_t src_port, uint16_t dst_port, uint32_t seq,
                        uint32_t ack, uint8_t flags, const uint8_t *payload, size_t payload_len) {
    memset(segment, 0, 20);
    segment[0] = (uint8_t)(src_port >> 8);
    segment[1] = (uint8_t)(src_port & 0xff);
    segment[2] = (uint8_t)(dst_port >> 8);
    segment[3] = (uint8_t)(dst_port & 0xff);
    segment[4] = (uint8_t)(seq >> 24);
    segment[5] = (uint8_t)(seq >> 16);
    segment[6] = (uint8_t)(seq >> 8);
    segment[7] = (uint8_t)(seq & 0xff);
    segment[8] = (uint8_t)(ack >> 24);
    segment[9] = (uint8_t)(ack >> 16);
    segment[10] = (uint8_t)(ack >> 8);
    segment[11] = (uint8_t)(ack & 0xff);
    segment[12] = 5 << 4; /* header length, no options */
    segment[13] = flags;
    segment[14] = 0xff;
    segment[15] = 0xff;
    memcpy(segment + 20, payload, payload_len);
    return 20 + payload_len;
}

struct tcp_view {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t flags;
    const uint8_t *payload;
    size_t payload_len;
};

static int parse_tcp(const struct ipv4_view *ip, struct tcp_view *view) {
    if (ip->payload_len < 20) {
        return 0;
    }
    const uint8_t *segment = ip->payload;
    view->src_port = (uint16_t)(((uint16_t)segment[0] << 8) | segment[1]);
    view->dst_port = (uint16_t)(((uint16_t)segment[2] << 8) | segment[3]);
    view->seq = ((uint32_t)segment[4] << 24) | ((uint32_t)segment[5] << 16) |
                ((uint32_t)segment[6] << 8) | segment[7];
    view->ack = ((uint32_t)segment[8] << 24) | ((uint32_t)segment[9] << 16) |
                ((uint32_t)segment[10] << 8) | segment[11];
    view->flags = segment[13];
    size_t header = (size_t)(segment[12] >> 4) * 4;
    if (header < 20 || header > ip->payload_len) {
        return 0;
    }
    view->payload = segment + header;
    view->payload_len = ip->payload_len - header;
    return 1;
}

/* Fills in the TCP checksum once the segment sits in a packet buffer. */
static void finish_tcp_checksum(uint8_t *packet, uint32_t src, uint32_t dst, size_t segment_len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src, 4);
    memcpy(pseudo + 4, &dst, 4);
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10] = (uint8_t)(segment_len >> 8);
    pseudo[11] = (uint8_t)(segment_len & 0xff);
    uint32_t sum = sum16(pseudo, 12) + sum16(packet + 20, segment_len);
    uint16_t check = fold(sum);
    packet[20 + 16] = (uint8_t)(check >> 8);
    packet[20 + 17] = (uint8_t)(check & 0xff);
}

static void finish_udp_checksum(uint8_t *packet, uint32_t src, uint32_t dst, size_t segment_len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src, 4);
    memcpy(pseudo + 4, &dst, 4);
    pseudo[8] = 0;
    pseudo[9] = 17;
    pseudo[10] = (uint8_t)(segment_len >> 8);
    pseudo[11] = (uint8_t)(segment_len & 0xff);
    uint32_t sum = sum16(pseudo, 12) + sum16(packet + 20, segment_len);
    uint16_t check = fold(sum);
    if (check == 0) {
        check = 0xffff;
    }
    packet[20 + 6] = (uint8_t)(check >> 8);
    packet[20 + 7] = (uint8_t)(check & 0xff);
}

/* --- DNS ---------------------------------------------------------------- */

static size_t build_dns_query(uint8_t *message, uint16_t id, const char *name) {
    memset(message, 0, 12);
    message[0] = (uint8_t)(id >> 8);
    message[1] = (uint8_t)(id & 0xff);
    message[2] = 0x01; /* recursion desired */
    message[5] = 1;    /* one question */
    size_t offset = 12;
    const char *label = name;
    while (*label != '\0') {
        const char *dot = strchr(label, '.');
        size_t length = dot ? (size_t)(dot - label) : strlen(label);
        if (length == 0 || length > 63) {
            return 0;
        }
        message[offset++] = (uint8_t)length;
        memcpy(message + offset, label, length);
        offset += length;
        if (!dot) {
            break;
        }
        label = dot + 1;
    }
    message[offset++] = 0;
    message[offset++] = 0; /* type A */
    message[offset++] = 1;
    message[offset++] = 0; /* class IN */
    message[offset++] = 1;
    return offset;
}

static int skip_dns_name(const uint8_t *message, size_t length, size_t *offset) {
    size_t position = *offset;
    while (position < length) {
        uint8_t value = message[position];
        if ((value & 0xc0) == 0xc0) {
            if (position + 1 >= length) {
                return 0;
            }
            *offset = position + 2;
            return 1;
        }
        if (value == 0) {
            *offset = position + 1;
            return 1;
        }
        if (value > 63) {
            return 0;
        }
        position += 1 + value;
    }
    return 0;
}

/*
 * Reads one A answer. Returns 1 and the address when the message is a NOERROR
 * answer to the query with that id.
 */
static int parse_dns_answer(const uint8_t *message, size_t length, uint16_t id, uint32_t *address) {
    if (length < 12) {
        return 0;
    }
    uint16_t reply_id = (uint16_t)(((uint16_t)message[0] << 8) | message[1]);
    if (reply_id != id || (message[2] & 0x80) == 0) {
        return 0;
    }
    if ((message[3] & 0x0f) != 0) {
        return 0;
    }
    size_t offset = 12;
    if (!skip_dns_name(message, length, &offset) || offset + 4 > length) {
        return 0;
    }
    offset += 4; /* type and class of the question */
    uint16_t answers = (uint16_t)(((uint16_t)message[6] << 8) | message[7]);
    for (uint16_t index = 0; index < answers; index++) {
        if (!skip_dns_name(message, length, &offset) || offset + 10 > length) {
            return 0;
        }
        uint16_t type = (uint16_t)(((uint16_t)message[offset] << 8) | message[offset + 1]);
        uint16_t class_value =
            (uint16_t)(((uint16_t)message[offset + 2] << 8) | message[offset + 3]);
        uint16_t rd_length =
            (uint16_t)(((uint16_t)message[offset + 8] << 8) | message[offset + 9]);
        offset += 10;
        if (offset + rd_length > length) {
            return 0;
        }
        if (type == 1 && class_value == 1 && rd_length == 4) {
            memcpy(address, message + offset, 4);
            return 1;
        }
        offset += rd_length;
    }
    return 0;
}

/* --- the node ----------------------------------------------------------- */

static latchet_node NODE = 0;
static latchet_packet IFACE = 0;
static struct packet_queue QUEUE = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER,
};

static uint32_t APP = 0;  /* this program's pretend address */
static uint32_t DNS = 0;  /* the reserved resolver address */
static uint16_t next_id = 1;

static int send_packet(const uint8_t *packet, size_t length) {
    int32_t status = latchet_packet_input(IFACE, packet, length, NULL);
    if (status != LATCHET_OK) {
        return 0;
    }
    return 1;
}

/* Sends one UDP datagram from the local application address. */
static int send_udp(uint32_t dst, uint16_t dst_port, uint16_t src_port, const uint8_t *payload,
                    size_t payload_len) {
    uint8_t packet[MAX_PACKET];
    size_t segment_len = 8 + payload_len;
    memset(packet + 20, 0, 8);
    packet[20] = (uint8_t)(src_port >> 8);
    packet[21] = (uint8_t)(src_port & 0xff);
    packet[22] = (uint8_t)(dst_port >> 8);
    packet[23] = (uint8_t)(dst_port & 0xff);
    packet[24] = (uint8_t)(segment_len >> 8);
    packet[25] = (uint8_t)(segment_len & 0xff);
    memcpy(packet + 28, payload, payload_len);
    size_t total = build_ipv4(packet, APP, dst, 17, packet + 20, segment_len, next_id++);
    finish_udp_checksum(packet, APP, dst, segment_len);
    return send_packet(packet, total);
}

static int send_tcp(uint32_t dst, uint16_t dst_port, uint16_t src_port, uint32_t seq,
                    uint32_t ack, uint8_t flags, const uint8_t *payload, size_t payload_len) {
    uint8_t segment[MAX_PACKET];
    size_t segment_len = build_tcp(segment, src_port, dst_port, seq, ack, flags, payload, payload_len);
    uint8_t packet[MAX_PACKET];
    size_t total = build_ipv4(packet, APP, dst, 6, segment, segment_len, next_id++);
    finish_tcp_checksum(packet, APP, dst, segment_len);
    return send_packet(packet, total);
}

/* Waits for a UDP reply from the resolver and returns the address it carries. */
static int wait_dns_answer(uint16_t id, uint32_t *address, int timeout_ms) {
    unsigned char buffer[MAX_PACKET];
    int deadline = timeout_ms;
    while (deadline > 0) {
        size_t length = queue_take(&QUEUE, buffer, 500);
        deadline -= 500;
        if (length == 0) {
            continue;
        }
        struct ipv4_view ip;
        if (!parse_ipv4(buffer, length, &ip) || ip.proto != 17 || ip.payload_len < 8) {
            continue;
        }
        uint16_t source_port = (uint16_t)(((uint16_t)ip.payload[0] << 8) | ip.payload[1]);
        if (ip.src != DNS || source_port != 53) {
            continue;
        }
        if (parse_dns_answer(ip.payload + 8, ip.payload_len - 8, id, address)) {
            return 1;
        }
    }
    return 0;
}

/* Resolves one name through the node's answerer, retrying while the map settles. */
static int resolve(const char *name, uint32_t *address) {
    uint8_t query[300];
    for (int attempt = 0; attempt < 20; attempt++) {
        uint16_t id = next_id++;
        size_t query_len = build_dns_query(query, id, name);
        if (query_len == 0) {
            return 0;
        }
        if (!send_udp(DNS, 53, (uint16_t)(40000 + (id % 1000)), query, query_len)) {
            return 0;
        }
        if (wait_dns_answer(id, address, 800)) {
            return 1;
        }
        usleep(200000);
    }
    return 0;
}

/* --- checks ------------------------------------------------------------- */

struct tcp_connection {
    uint32_t peer;
    uint16_t peer_port;
    uint16_t local_port;
    uint32_t local_seq;
    uint32_t peer_seq;
};

static int tcp_open(struct tcp_connection *connection, uint32_t peer, uint16_t port) {
    connection->peer = peer;
    connection->peer_port = port;
    connection->local_port = (uint16_t)(30000 + (next_id % 20000));
    connection->local_seq = 1000;
    unsigned char buffer[MAX_PACKET];
    for (int attempt = 0; attempt < 3; attempt++) {
        if (!send_tcp(peer, port, connection->local_port, connection->local_seq, 0, 0x02, NULL, 0)) {
            return 0;
        }
        /* The SYN-ACK is the first segment from the peer port to our port. */
        int waited = 0;
        while (waited < CHECK_TIMEOUT_MS) {
            size_t length = queue_take(&QUEUE, buffer, 500);
            waited += 500;
            if (length == 0) {
                continue;
            }
            struct ipv4_view ip;
            struct tcp_view tcp;
            if (!parse_ipv4(buffer, length, &ip) || ip.proto != 6) {
                continue;
            }
            if (!parse_tcp(&ip, &tcp)) {
                continue;
            }
            if (tcp.src_port != port || tcp.dst_port != connection->local_port) {
                continue;
            }
            if (getenv("PACKET_ABI_DEBUG") != NULL) {
                fprintf(stderr, "diag tcp from %u to %u flags=0x%x seq=%u ack=%u len=%zu\n",
                        tcp.src_port, tcp.dst_port, tcp.flags, tcp.seq, tcp.ack,
                        tcp.payload_len);
            }
            if ((tcp.flags & 0x12) == 0x12) {
                connection->peer_seq = tcp.seq + 1;
                connection->local_seq += 1;
                send_tcp(peer, port, connection->local_port, connection->local_seq,
                         connection->peer_seq, 0x10, NULL, 0);
                return 1;
            }
        }
    }
    return 0;
}

/* Sends bytes and returns how many payload bytes came back from the peer. */
static size_t tcp_roundtrip(struct tcp_connection *connection, const uint8_t *payload,
                            size_t payload_len, uint8_t *reply, size_t reply_cap, int timeout_ms) {
    if (!send_tcp(connection->peer, connection->peer_port, connection->local_port,
                  connection->local_seq, connection->peer_seq, 0x18, payload, payload_len)) {
        return 0;
    }
    connection->local_seq += (uint32_t)payload_len;
    unsigned char buffer[MAX_PACKET];
    size_t collected = 0;
    int waited = 0;
    int idle = 0;
    while (waited < timeout_ms && collected < reply_cap) {
        size_t length = queue_take(&QUEUE, buffer, 500);
        waited += 500;
        if (length == 0) {
            idle += 500;
            /* A response that arrived and then went quiet is complete for a
             * connection this test does not keep open. */
            if (collected > 0 && idle >= 1000) {
                break;
            }
            continue;
        }
        idle = 0;
        struct ipv4_view ip;
        struct tcp_view tcp;
        if (!parse_ipv4(buffer, length, &ip) || ip.proto != 6) {
            continue;
        }
        if (!parse_tcp(&ip, &tcp)) {
            continue;
        }
        if (getenv("PACKET_ABI_DEBUG") != NULL) {
            fprintf(stderr, "diag roundtrip src=%u dst=%u flags=0x%x seq=%u len=%zu\n",
                    tcp.src_port, tcp.dst_port, tcp.flags, tcp.seq, tcp.payload_len);
        }
        if (tcp.src_port != connection->peer_port || tcp.dst_port != connection->local_port) {
            continue;
        }
        if (tcp.payload_len == 0) {
            continue;
        }
        // The peer retransmits until this end acknowledges; only the bytes at
        // the expected sequence number are new.
        if (tcp.seq != connection->peer_seq) {
            continue;
        }
        size_t copy = tcp.payload_len;
        if (copy > reply_cap - collected) {
            copy = reply_cap - collected;
        }
        memcpy(reply + collected, tcp.payload, copy);
        collected += copy;
        connection->peer_seq += (uint32_t)tcp.payload_len;
        send_tcp(connection->peer, connection->peer_port, connection->local_port,
                 connection->local_seq, connection->peer_seq, 0x10, NULL, 0);
        if (collected >= reply_cap) {
            break;
        }
    }
    return collected;
}

/* Extracts a JSON string field from the flat document the ABI returns. */
static int json_field(const char *json, const char *key, char *out, size_t out_len) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char *found = strstr(json, needle);
    if (!found) {
        return 0;
    }
    found += strlen(needle);
    const char *end = strchr(found, '"');
    if (!end || (size_t)(end - found) >= out_len) {
        return 0;
    }
    memcpy(out, found, (size_t)(end - found));
    out[end - found] = '\0';
    return 1;
}

/*
 * Reads the local block out of the first route of the document. Returns 1 and
 * the first two octets when the first route is a /16.
 */
static int block_of(const char *json, int *first, int *second) {
    const char *routes = strstr(json, "\"routes\":[\"");
    if (!routes) {
        return 0;
    }
    int a, b, c, d, prefix;
    if (sscanf(routes + strlen("\"routes\":[\""), "%d.%d.%d.%d/%d", &a, &b, &c, &d, &prefix) != 5 ||
        prefix != 16 || c != 0 || d != 0) {
        return 0;
    }
    *first = a;
    *second = b;
    return 1;
}

/* Reads a small file into a new string, or returns NULL. */
static char *read_file(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        return NULL;
    }
    char *text = calloc(1, 65536);
    size_t got = text ? fread(text, 1, 65535, file) : 0;
    fclose(file);
    if (text && got == 0) {
        free(text);
        return NULL;
    }
    return text;
}

/* The block and address of a fresh configuration, or 0 when the call failed. */
static int current_block(int *first, int *second, char *address, size_t address_len) {
    char *config = NULL;
    if (latchet_packet_config_json(NODE, &config, NULL) != LATCHET_OK || config == NULL) {
        return 0;
    }
    int ok = block_of(config, first, second) && json_field(config, "address", address, address_len);
    latchet_string_free(config);
    return ok;
}

/* Counts the entries of the routes array that contain `needle`. */
static int routes_with_prefix(const char *json, const char *needle) {
    const char *start = strstr(json, "\"routes\":[");
    const char *end = start ? strchr(start, ']') : NULL;
    int count = 0;
    if (!start || !end) {
        return -1;
    }
    for (const char *at = start; (at = strstr(at, needle)) != NULL && at < end; at += strlen(needle)) {
        count++;
    }
    return count;
}

/* Counts the routes that start inside the block: only the /16 itself may. */
static int block_route_count(const char *json, int first, int second) {
    char needle[16];
    snprintf(needle, sizeof(needle), "\"%d.%d.", first, second);
    return routes_with_prefix(json, needle);
}

static void *detach_thread(void *argument) {
    int32_t *status = argument;
    *status = latchet_packet_detach(IFACE, NULL);
    return NULL;
}

/* The node's IPv6 address must lie inside the /48 the document names. */
static int ipv6_in_network(const char *config) {
    char address_text[64];
    char network_text[64];
    if (!json_field(config, "address_v6", address_text, sizeof(address_text)) ||
        !json_field(config, "overlay_v6", network_text, sizeof(network_text))) {
        return 0;
    }
    char *slash = strchr(network_text, '/');
    if (slash == NULL || strcmp(slash, "/48") != 0) {
        return 0;
    }
    *slash = '\0';
    struct in6_addr address;
    struct in6_addr network;
    return inet_pton(AF_INET6, address_text, &address) == 1 && inet_pton(AF_INET6, network_text, &network) == 1 &&
           network.s6_addr[0] == 0xfd && memcmp(&address, &network, 6) == 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s SUFFIX PEER_NAME ROUTED_NAME [ROUTED_PORT]\n", argv[0]);
        return 2;
    }
    const char *suffix = argv[1];
    const char *peer_name = argv[2];
    const char *routed_name = argv[3];
    int routed_port = argc > 4 ? atoi(argv[4]) : 8080;
    const char *routed_ip = argc > 5 ? argv[5] : "-";
    inet_pton(AF_INET, APP_ADDRESS, &APP);

    /* Join the network. The token comes from LATCHET_JOIN. */
    char *error = NULL;
    latchet_options options = {0};
    options.size = sizeof(options);
    const char *state_dir = getenv("LATCHET_PACKET_STATE_DIR");
    int stateful = state_dir != NULL && *state_dir != '\0';
    if (stateful) {
        options.state_dir = state_dir;
    } else {
        options.flags = LATCHET_FLAG_EPHEMERAL;
    }
    options.name = "pkta";
    int32_t status = latchet_up(&options, &NODE, &error);
    if (status != LATCHET_OK) {
        fprintf(stderr, "latchet_up failed: %s\n", error ? error : "(no error)");
        latchet_string_free(error);
        return 1;
    }

    /* What the host has to configure, including the resolver address. */
    char *config = NULL;
    status = latchet_packet_config_json(NODE, &config, &error);
    if (status != LATCHET_OK || config == NULL) {
        fprintf(stderr, "latchet_packet_config_json failed\n");
        return 1;
    }
    printf("config %s\n", config);
    fflush(stdout);
    char dns_text[64];
    char address_text[64];
    if (!json_field(config, "dns", dns_text, sizeof(dns_text)) ||
        !json_field(config, "address", address_text, sizeof(address_text))) {
        fprintf(stderr, "the config document has no dns or address field\n");
        latchet_string_free(config);
        return 1;
    }
    int block_first = 0;
    int block_second = 0;
    /* IPv4 comes from the local block, never from a range the network fixes. */
    report("config-no-overlay", strstr(config, "\"overlay\"") == NULL);
    report("config-ipv6-in-network", ipv6_in_network(config));
    report("config-one-block-route",
           block_of(config, &block_first, &block_second) &&
               routes_with_prefix(config, "/16\"") == 1 && block_route_count(config, block_first, block_second) == 1);
    latchet_string_free(config);
    inet_pton(AF_INET, dns_text, &DNS);

    status = latchet_packet_attach(NODE, on_packet, &QUEUE, &IFACE, &error);
    if (status != LATCHET_OK) {
        fprintf(stderr, "latchet_packet_attach failed: %s\n", error ? error : "(no error)");
        latchet_string_free(error);
        return 1;
    }
    report("attach", 1);

    /*
     * A node has one interface. A second attach is refused before it starts
     * anything, so its callback is never called, not even once.
     */
    latchet_packet second = 0;
    status = latchet_packet_attach(NODE, on_second, NULL, &second, NULL);
    report("second-attach-refused", status == LATCHET_INVALID_ARGUMENT && second == 0);

    /* 1. A name query for a peer of the network. */
    char peer_fqdn[300];
    snprintf(peer_fqdn, sizeof(peer_fqdn), "%s.%s", peer_name, suffix);
    uint32_t peer_address = 0;
    int resolved = resolve(peer_fqdn, &peer_address);
    report("dns-peer", resolved);
    if (resolved) {
        /* The peer's address was chosen on this device, inside the block. */
        const uint8_t *octets = (const uint8_t *)&peer_address;
        report("dns-peer-in-block", octets[0] == block_first && octets[1] == block_second);
    }

    /*
     * 1b. The phone moves to a carrier network: an address in 100.64.0.0/10
     * appears on the device. The attached interface stays on its block, so
     * the configuration the host reads now must describe that block and leave
     * node-config.json alone; otherwise the host would route the block's
     * traffic around the tunnel.
     */
    int moved = 0;
    if (stateful) {
        char config_path[512];
        snprintf(config_path, sizeof(config_path), "%s/node-config.json", state_dir);
        char *config_before = read_file(config_path);
        moved = system("ip link add pktmove0 type dummy && ip addr add 100.80.3.9/32 dev pktmove0 && "
                       "ip link set pktmove0 up") == 0;
        report("move-to-carrier-network", moved);
        int stable = 1;
        for (int call = 0; call < 2; call++) {
            int first = 0, second = 0;
            char address[64] = "";
            stable = stable && current_block(&first, &second, address, sizeof(address)) &&
                     first == block_first && second == block_second && strcmp(address, address_text) == 0;
        }
        report("config-stable-while-attached", moved && stable);
        char *config_after = read_file(config_path);
        report("config-file-untouched", config_before != NULL && config_after != NULL &&
                                            strcmp(config_before, config_after) == 0);

        /* The seed must not be computable from the public node key. */
        char seed[64] = "";
        char node_id[80] = "";
        char *status_json = NULL;
        int have_seed = config_after != NULL &&
                        json_field(config_after, "local_addr_seed", seed, sizeof(seed)) && strlen(seed) == 32;
        int have_id = latchet_status_json(NODE, &status_json, NULL) == LATCHET_OK && status_json != NULL &&
                      json_field(status_json, "node_id", node_id, sizeof(node_id)) && strlen(node_id) >= 32;
        report("seed-not-node-key", have_seed && have_id && strncmp(seed, node_id, 32) != 0);
        latchet_string_free(status_json);
        free(config_before);
        free(config_after);
    }

    /* 2. TCP handshake and byte round trip to the peer. */
    if (resolved) {
        struct tcp_connection connection;
        int opened = tcp_open(&connection, peer_address, 8000);
        report("tcp-handshake", opened);
        if (opened) {
            uint8_t reply[256];
            size_t got = tcp_roundtrip(&connection, (const uint8_t *)"packet-mode-ping", 16, reply,
                                       sizeof(reply), CHECK_TIMEOUT_MS);
            int echoed = got == 16 && memcmp(reply, "packet-mode-ping", 16) == 0;
            report("tcp-roundtrip", echoed);
        }
    } else {
        report("tcp-handshake", 0);
        report("tcp-roundtrip", 0);
    }

    /* 3. Malformed and oversized input is refused without stopping anything. */
    {
        /* A packet shorter than an IPv4 header and a packet whose version is
         * not 4 are dropped by the stack and must not disturb the interface. */
        uint8_t short_packet[5] = {0x45, 0, 0, 0, 0};
        uint8_t wrong_version[40];
        memset(wrong_version, 0x60, sizeof(wrong_version));
        report("malformed-accepted",
               latchet_packet_input(IFACE, short_packet, sizeof(short_packet), NULL) == LATCHET_OK &&
                   latchet_packet_input(IFACE, wrong_version, sizeof(wrong_version), NULL) == LATCHET_OK);
        /* A packet longer than the interface MTU is refused with a status. */
        uint8_t oversized[MAX_PACKET + 1];
        memset(oversized, 0, sizeof(oversized));
        report("oversized-rejected",
               latchet_packet_input(IFACE, oversized, sizeof(oversized), NULL) == LATCHET_INVALID_ARGUMENT);
    }

    /* 4. UDP round trip to the peer. */
    {
        static const char datagram[] = "packet-mode-udp";
        int echoed = 0;
        for (int attempt = 0; attempt < 3 && !echoed; attempt++) {
            if (!send_udp(peer_address, 9000, 45000, (const uint8_t *)datagram, sizeof(datagram) - 1)) {
                break;
            }
            unsigned char buffer[MAX_PACKET];
            int waited = 0;
            while (waited < CHECK_TIMEOUT_MS) {
                size_t length = queue_take(&QUEUE, buffer, 500);
                waited += 500;
                if (length == 0) {
                    continue;
                }
                struct ipv4_view ip;
                if (!parse_ipv4(buffer, length, &ip) || ip.proto != 17 || ip.payload_len < 8) {
                    continue;
                }
                uint16_t source_port =
                    (uint16_t)(((uint16_t)ip.payload[0] << 8) | ip.payload[1]);
                size_t payload_len = ip.payload_len - 8;
                if (source_port != 9000 || payload_len != sizeof(datagram) - 1) {
                    continue;
                }
                if (memcmp(ip.payload + 8, datagram, payload_len) == 0) {
                    echoed = 1;
                    break;
                }
            }
        }
        report("udp-roundtrip", echoed);
    }

    /* 5. A routed host name: the answer is a mapping address, and a connection
     *    to it reaches the service behind the router. The leg is skipped by
     *    passing "-" as the name, which a run without a router uses. */
    if (strcmp(routed_name, "-") != 0) {
    uint32_t routed_address = 0;
    int routed_resolved = resolve(routed_name, &routed_address);
    char routed_text[32] = "";
    if (routed_resolved) {
        struct in_addr readable;
        readable.s_addr = routed_address;
        snprintf(routed_text, sizeof(routed_text), "%s", inet_ntoa(readable));
    }
    report("dns-routed", routed_resolved);
    if (routed_resolved) {
        /* The address must come from the reserved mapping range. */
        uint8_t first = 0;
        memcpy(&first, &routed_address, 1);
        uint8_t second = 0;
        memcpy(&second, (const uint8_t *)&routed_address + 1, 1);
        report("dns-routed-reserved", first == block_first && second == block_second);
        struct tcp_connection connection;
        int opened = tcp_open(&connection, routed_address, (uint16_t)routed_port);
        report("route-handshake", opened);
        if (opened) {
            static const char request[] =
                "GET /packet HTTP/1.0\r\nHost: routed.test\r\nConnection: close\r\n\r\n";
            uint8_t reply[2048];
            size_t got = tcp_roundtrip(&connection, (const uint8_t *)request, sizeof(request) - 1,
                                       reply, sizeof(reply), 15000);
            int served = got > 0 && memmem(reply, got, "customer-http", 13) != NULL;
            report("route-http", served);
        } else {
            report("route-http", 0);
        }
    } else {
        report("dns-routed-reserved", 0);
        report("route-handshake", 0);
        report("route-http", 0);
    }
    }

    /* 6. A routed address: the same route covers a network by CIDR, so a
     *    connection to an address inside it is routed with the address as the
     *    target. */
    if (strcmp(routed_ip, "-") != 0) {
        struct in_addr parsed;
        uint32_t routed_address = 0;
        int have_address = inet_pton(AF_INET, routed_ip, &parsed) == 1;
        if (have_address) {
            routed_address = parsed.s_addr;
        }
        struct tcp_connection connection;
        int opened = have_address && tcp_open(&connection, routed_address, (uint16_t)routed_port);
        report("route-ip-handshake", opened);
        if (opened) {
            static const char request[] =
                "GET /packet-ip HTTP/1.0\r\nHost: routed.test\r\nConnection: close\r\n\r\n";
            uint8_t reply[2048];
            size_t got = tcp_roundtrip(&connection, (const uint8_t *)request, sizeof(request) - 1,
                                       reply, sizeof(reply), 15000);
            int served = got > 0 && memmem(reply, got, "customer-http", 13) != NULL;
            report("route-ip-http", served);
        } else {
            report("route-ip-http", 0);
        }
    }

    /* Give the callback a moment to report a dropped packet count. */
    printf("dropped %ld\n", QUEUE.dropped);
    fflush(stdout);

    /*
     * Two threads detach the same interface. Both calls return success, and
     * once they have returned the callback is not called again: that is what
     * lets the caller release the callback's context.
     */
    pthread_t detachers[2];
    int32_t detached[2] = {-1, -1};
    for (int index = 0; index < 2; index++) {
        pthread_create(&detachers[index], NULL, detach_thread, &detached[index]);
    }
    for (int index = 0; index < 2; index++) {
        pthread_join(detachers[index], NULL);
    }
    pthread_mutex_lock(&QUEUE.lock);
    long calls_at_detach = CALLBACKS;
    pthread_mutex_unlock(&QUEUE.lock);
    usleep(300 * 1000);
    pthread_mutex_lock(&QUEUE.lock);
    long calls_later = CALLBACKS;
    pthread_mutex_unlock(&QUEUE.lock);
    report("detach-both-callers",
           detached[0] == LATCHET_OK && detached[1] == LATCHET_OK);
    report("no-callback-after-detach", calls_later == calls_at_detach);
    report("second-callback-never-ran", __sync_fetch_and_add(&SECOND_CALLBACKS, 0) == 0);
    /* Detaching again is a no-op that still reports success. */
    report("detach-repeat", latchet_packet_detach(IFACE, NULL) == LATCHET_OK);
    IFACE = 0;
    if (stateful) {
        /* Detached, the next configuration is a new choice off the carrier
         * range; that is how a host moves the tunnel to another block. */
        int first = 0, second = 0;
        char address[64] = "";
        int chosen = current_block(&first, &second, address, sizeof(address));
        report("config-rechosen-after-detach",
               moved && chosen && (first != block_first || second != block_second));
        if (system("ip link del pktmove0") != 0) {
            fprintf(stderr, "the dummy interface pktmove0 could not be removed\n");
        }
    }
    queue_close(&QUEUE);
    latchet_node_free(NODE);
    puts(failures == 0 ? "RESULT ok" : "RESULT FAIL");
    return failures == 0 ? 0 : 1;
}
