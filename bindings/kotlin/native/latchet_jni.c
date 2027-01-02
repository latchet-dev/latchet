/*
 * JNI layer between dev.latchet.Native and the Latchet C ABI.
 *
 * It only converts arguments and results: strings cross as UTF-8 byte arrays
 * (the JNI string functions use modified UTF-8, which the library would
 * reject for some characters), and a failed call becomes a LatchetException
 * that carries the library's error object. No state lives here.
 */
#include <errno.h>
#include <jni.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "latchet.h"

#define PKG "dev/latchet/"

/* Frees a char * the library returned. */
static void drop(char *text) { latchet_string_free(text); }

/* Copies a Java byte array into a NUL terminated C string; null stays null. */
static char *take_cstr(JNIEnv *env, jbyteArray array) {
    if (array == NULL) {
        return NULL;
    }
    jsize length = (*env)->GetArrayLength(env, array);
    char *text = malloc((size_t)length + 1);
    if (text == NULL) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, array, 0, length, (jbyte *)text);
    text[length] = '\0';
    return text;
}

/* Builds a byte array from a C string; null stays null. */
static jbyteArray make_bytes(JNIEnv *env, const char *text) {
    if (text == NULL) {
        return NULL;
    }
    size_t length = strlen(text);
    jbyteArray array = (*env)->NewByteArray(env, (jsize)length);
    if (array != NULL) {
        (*env)->SetByteArrayRegion(env, array, 0, (jsize)length, (const jbyte *)text);
    }
    return array;
}

/* Throws LatchetException(status, errorJson) and releases the error string. */
static void throw_error(JNIEnv *env, int32_t status, char *error) {
    jclass type = (*env)->FindClass(env, PKG "LatchetException");
    if (type != NULL) {
        jmethodID constructor = (*env)->GetMethodID(env, type, "<init>", "(I[B)V");
        if (constructor != NULL) {
            jbyteArray text = make_bytes(env, error);
            jobject failure = (*env)->NewObject(env, type, constructor, (jint)status, text);
            if (failure != NULL) {
                (*env)->Throw(env, (jthrowable)failure);
            }
        }
    }
    drop(error);
}

static void throw_memory(JNIEnv *env) {
    jclass type = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
    if (type != NULL) {
        (*env)->ThrowNew(env, type, "latchet: out of memory");
    }
}

/* A new instance of a binding class; the constructor signature is given. */
static jobject make_object(JNIEnv *env, const char *name, const char *signature, ...) {
    jclass type = (*env)->FindClass(env, name);
    if (type == NULL) {
        return NULL;
    }
    jmethodID constructor = (*env)->GetMethodID(env, type, "<init>", signature);
    if (constructor == NULL) {
        return NULL;
    }
    va_list args;
    va_start(args, signature);
    jobject object = (*env)->NewObjectV(env, type, constructor, args);
    va_end(args);
    return object;
}

JNIEXPORT jint JNICALL Java_dev_latchet_Native_abiVersion(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)latchet_abi_version();
}

JNIEXPORT jint JNICALL Java_dev_latchet_Native_headerAbiVersion(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)LATCHET_ABI_VERSION;
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_version(JNIEnv *env, jclass cls) {
    (void)cls;
    return make_bytes(env, latchet_version());
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_commit(JNIEnv *env, jclass cls) {
    (void)cls;
    return make_bytes(env, latchet_commit());
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_up(JNIEnv *env, jclass cls, jbyteArray join, jbyteArray state_dir,
                                                   jbyteArray name, jint flags, jint timeout_ms,
                                                   jint shutdown_timeout_ms) {
    (void)cls;
    char *join_c = take_cstr(env, join);
    char *state_c = take_cstr(env, state_dir);
    char *name_c = take_cstr(env, name);
    latchet_options options;
    memset(&options, 0, sizeof(options));
    options.size = sizeof(options);
    options.flags = (uint32_t)flags;
    options.join_token = join_c;
    options.state_dir = state_c;
    options.name = name_c;
    options.timeout_ms = timeout_ms;
    options.shutdown_timeout_ms = shutdown_timeout_ms;
    latchet_node node = 0;
    char *error = NULL;
    int32_t status = latchet_up(&options, &node, &error);
    /* The join key is a credential: do not leave it in freed heap. */
    if (join_c != NULL) {
        memset(join_c, 0, strlen(join_c));
    }
    free(join_c);
    free(state_c);
    free(name_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)node;
}

/* Returns the status: zero for done, LATCHET_TIMEOUT when the shutdown carries on. */
JNIEXPORT jint JNICALL Java_dev_latchet_Native_shutdown(JNIEnv *env, jclass cls, jlong node, jint timeout_ms) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_shutdown((latchet_node)node, timeout_ms, &error);
    if (status != LATCHET_OK) {
        if (status == LATCHET_TIMEOUT) {
            drop(error);
            return status;
        }
        throw_error(env, status, error);
    }
    return status;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_nodeFree(JNIEnv *env, jclass cls, jlong node) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_node_close((latchet_node)node, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_listen(JNIEnv *env, jclass cls, jlong node, jint port,
                                                       jint timeout_ms) {
    (void)cls;
    latchet_listener listener = 0;
    char *error = NULL;
    int32_t status = latchet_listen((latchet_node)node, (uint16_t)port, timeout_ms, &listener, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)listener;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_listenerFree(JNIEnv *env, jclass cls, jlong listener) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_listener_close((latchet_listener)listener, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

/* NativeStream(long stream, int fd, byte[] peerJson) */
static jobject stream_object(JNIEnv *env, latchet_stream stream, int32_t fd, char *peer) {
    jbyteArray peer_bytes = make_bytes(env, peer);
    drop(peer);
    jobject object = make_object(env, PKG "NativeStream", "(JI[B)V", (jlong)stream, (jint)fd, peer_bytes);
    if (object == NULL) {
        /* The descriptor and handle are the caller's to release; do not leak them. */
        close(fd);
        latchet_stream_free(stream);
    }
    return object;
}

JNIEXPORT jobject JNICALL Java_dev_latchet_Native_accept(JNIEnv *env, jclass cls, jlong listener, jint timeout_ms) {
    (void)cls;
    latchet_stream stream = 0;
    int32_t fd = -1;
    char *peer = NULL;
    char *error = NULL;
    int32_t status = latchet_accept((latchet_listener)listener, timeout_ms, &stream, &fd, &peer, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    return stream_object(env, stream, fd, peer);
}

JNIEXPORT jobject JNICALL Java_dev_latchet_Native_dial(JNIEnv *env, jclass cls, jlong node, jbyteArray target,
                                                       jint port, jint timeout_ms) {
    (void)cls;
    char *target_c = take_cstr(env, target);
    if (target_c == NULL) {
        throw_memory(env);
        return NULL;
    }
    latchet_stream stream = 0;
    int32_t fd = -1;
    char *error = NULL;
    int32_t status = latchet_dial((latchet_node)node, target_c, (uint16_t)port, timeout_ms, &stream, &fd, &error);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    return stream_object(env, stream, fd, NULL);
}

JNIEXPORT jobject JNICALL Java_dev_latchet_Native_dialVia(JNIEnv *env, jclass cls, jlong node, jbyteArray router,
                                                          jbyteArray target, jint port, jint timeout_ms) {
    (void)cls;
    char *router_c = take_cstr(env, router);
    char *target_c = take_cstr(env, target);
    if (router_c == NULL || target_c == NULL) {
        free(router_c);
        free(target_c);
        throw_memory(env);
        return NULL;
    }
    latchet_stream stream = 0;
    int32_t fd = -1;
    char *error = NULL;
    int32_t status =
        latchet_dial_via((latchet_node)node, router_c, target_c, (uint16_t)port, timeout_ms, &stream, &fd, &error);
    free(router_c);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    return stream_object(env, stream, fd, NULL);
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_expose(JNIEnv *env, jclass cls, jlong node, jint port,
                                                       jbyteArray local_addr, jint timeout_ms) {
    (void)cls;
    char *addr = take_cstr(env, local_addr);
    if (addr == NULL) {
        throw_memory(env);
        return 0;
    }
    latchet_service service = 0;
    char *error = NULL;
    int32_t status = latchet_expose((latchet_node)node, (uint16_t)port, addr, timeout_ms, &service, &error);
    free(addr);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)service;
}

/* Returns {service, localPort}. */
JNIEXPORT jlongArray JNICALL Java_dev_latchet_Native_forward(JNIEnv *env, jclass cls, jlong node, jint local_port,
                                                             jbyteArray target, jint target_port, jint timeout_ms) {
    (void)cls;
    char *target_c = take_cstr(env, target);
    if (target_c == NULL) {
        throw_memory(env);
        return NULL;
    }
    latchet_service service = 0;
    uint16_t bound = 0;
    char *error = NULL;
    int32_t status = latchet_forward((latchet_node)node, (uint16_t)local_port, target_c, (uint16_t)target_port,
                                     timeout_ms, &service, &bound, &error);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jlong values[2] = {(jlong)service, (jlong)bound};
    jlongArray result = (*env)->NewLongArray(env, 2);
    if (result == NULL) {
        latchet_service_free(service);
        return NULL;
    }
    (*env)->SetLongArrayRegion(env, result, 0, 2, values);
    return result;
}

/* NativeProxy(long service, byte[] url, byte[] socks5Url) */
JNIEXPORT jobject JNICALL Java_dev_latchet_Native_proxy(JNIEnv *env, jclass cls, jlong node, jint timeout_ms) {
    (void)cls;
    latchet_service service = 0;
    char *url = NULL;
    char *socks = NULL;
    char *error = NULL;
    int32_t status = latchet_proxy((latchet_node)node, timeout_ms, &service, &url, &socks, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray url_bytes = make_bytes(env, url);
    jbyteArray socks_bytes = make_bytes(env, socks);
    /* The URLs carry the proxy credentials: clear them before releasing. */
    if (url != NULL) {
        memset(url, 0, strlen(url));
    }
    if (socks != NULL) {
        memset(socks, 0, strlen(socks));
    }
    drop(url);
    drop(socks);
    jobject object = make_object(env, PKG "NativeProxy", "(J[B[B)V", (jlong)service, url_bytes, socks_bytes);
    if (object == NULL) {
        latchet_service_free(service);
    }
    return object;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_serviceFree(JNIEnv *env, jclass cls, jlong service) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_service_close((latchet_service)service, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_bindUdp(JNIEnv *env, jclass cls, jlong node, jint port,
                                                        jint timeout_ms) {
    (void)cls;
    latchet_udp_listener listener = 0;
    char *error = NULL;
    int32_t status = latchet_bind_udp((latchet_node)node, (uint16_t)port, timeout_ms, &listener, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)listener;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_udpListenerFree(JNIEnv *env, jclass cls, jlong listener) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_udp_listener_close((latchet_udp_listener)listener, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

/* NativeDatagram(byte[] data, byte[] peerJson) */
JNIEXPORT jobject JNICALL Java_dev_latchet_Native_udpRecvFrom(JNIEnv *env, jclass cls, jlong listener,
                                                              jint timeout_ms) {
    (void)cls;
    uint8_t *buffer = malloc(LATCHET_UDP_MAX_PAYLOAD);
    if (buffer == NULL) {
        throw_memory(env);
        return NULL;
    }
    size_t length = 0;
    char *peer = NULL;
    char *error = NULL;
    int32_t status = latchet_udp_recv_from((latchet_udp_listener)listener, buffer, LATCHET_UDP_MAX_PAYLOAD,
                                           timeout_ms, &length, &peer, &error);
    if (status != LATCHET_OK) {
        free(buffer);
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray data = (*env)->NewByteArray(env, (jsize)length);
    if (data != NULL) {
        (*env)->SetByteArrayRegion(env, data, 0, (jsize)length, (const jbyte *)buffer);
    }
    free(buffer);
    jbyteArray peer_bytes = make_bytes(env, peer);
    drop(peer);
    if (data == NULL || peer_bytes == NULL) {
        return NULL;
    }
    return make_object(env, PKG "NativeDatagram", "([B[B)V", data, peer_bytes);
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_udpSendTo(JNIEnv *env, jclass cls, jlong listener, jbyteArray peer,
                                                         jbyteArray data) {
    (void)cls;
    char *peer_c = take_cstr(env, peer);
    jsize length = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetPrimitiveArrayCritical(env, data, NULL);
    if (peer_c == NULL || bytes == NULL) {
        if (bytes != NULL) {
            (*env)->ReleasePrimitiveArrayCritical(env, data, bytes, JNI_ABORT);
        }
        free(peer_c);
        throw_memory(env);
        return;
    }
    char *error = NULL;
    int32_t status = latchet_udp_send_to((latchet_udp_listener)listener, peer_c, (const uint8_t *)bytes,
                                         (size_t)length, &error);
    (*env)->ReleasePrimitiveArrayCritical(env, data, bytes, JNI_ABORT);
    free(peer_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_dialUdp(JNIEnv *env, jclass cls, jlong node, jbyteArray target,
                                                        jint port, jint timeout_ms) {
    (void)cls;
    char *target_c = take_cstr(env, target);
    if (target_c == NULL) {
        throw_memory(env);
        return 0;
    }
    latchet_udp_socket socket = 0;
    char *error = NULL;
    int32_t status = latchet_dial_udp((latchet_node)node, target_c, (uint16_t)port, timeout_ms, &socket, &error);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)socket;
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_dialUdpVia(JNIEnv *env, jclass cls, jlong node, jbyteArray router,
                                                           jbyteArray target, jint port, jint timeout_ms) {
    (void)cls;
    char *router_c = take_cstr(env, router);
    char *target_c = take_cstr(env, target);
    if (router_c == NULL || target_c == NULL) {
        free(router_c);
        free(target_c);
        throw_memory(env);
        return 0;
    }
    latchet_udp_socket socket = 0;
    char *error = NULL;
    int32_t status =
        latchet_dial_udp_via((latchet_node)node, router_c, target_c, (uint16_t)port, timeout_ms, &socket, &error);
    free(router_c);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)socket;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_udpSocketFree(JNIEnv *env, jclass cls, jlong socket) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_udp_socket_close((latchet_udp_socket)socket, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_udpSend(JNIEnv *env, jclass cls, jlong socket, jbyteArray data) {
    (void)cls;
    jsize length = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetPrimitiveArrayCritical(env, data, NULL);
    if (bytes == NULL) {
        throw_memory(env);
        return;
    }
    char *error = NULL;
    int32_t status = latchet_udp_send((latchet_udp_socket)socket, (const uint8_t *)bytes, (size_t)length, &error);
    (*env)->ReleasePrimitiveArrayCritical(env, data, bytes, JNI_ABORT);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

/* Returns the payload, or null when the association ended. */
JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_udpRecv(JNIEnv *env, jclass cls, jlong socket,
                                                             jint timeout_ms) {
    (void)cls;
    uint8_t *buffer = malloc(LATCHET_UDP_MAX_PAYLOAD);
    if (buffer == NULL) {
        throw_memory(env);
        return NULL;
    }
    size_t length = 0;
    int32_t ended = 0;
    char *error = NULL;
    int32_t status = latchet_udp_recv((latchet_udp_socket)socket, buffer, LATCHET_UDP_MAX_PAYLOAD, timeout_ms,
                                      &length, &ended, &error);
    if (status != LATCHET_OK) {
        free(buffer);
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray data = NULL;
    if (!ended) {
        data = (*env)->NewByteArray(env, (jsize)length);
        if (data != NULL) {
            (*env)->SetByteArrayRegion(env, data, 0, (jsize)length, (const jbyte *)buffer);
        }
    }
    free(buffer);
    return data;
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_whois(JNIEnv *env, jclass cls, jlong node, jbyteArray addr) {
    (void)cls;
    char *addr_c = take_cstr(env, addr);
    if (addr_c == NULL) {
        throw_memory(env);
        return NULL;
    }
    char *peer = NULL;
    char *error = NULL;
    int32_t status = latchet_whois((latchet_node)node, addr_c, &peer, &error);
    free(addr_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray result = make_bytes(env, peer);
    drop(peer);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_statusJson(JNIEnv *env, jclass cls, jlong node) {
    (void)cls;
    char *json = NULL;
    char *error = NULL;
    int32_t status = latchet_status_json((latchet_node)node, &json, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray result = make_bytes(env, json);
    drop(json);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_routesJson(JNIEnv *env, jclass cls, jlong node) {
    (void)cls;
    char *json = NULL;
    char *error = NULL;
    int32_t status = latchet_routes_json((latchet_node)node, &json, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray result = make_bytes(env, json);
    drop(json);
    return result;
}

JNIEXPORT jlong JNICALL Java_dev_latchet_Native_eventsSubscribe(JNIEnv *env, jclass cls, jlong node) {
    (void)cls;
    latchet_event_stream stream = 0;
    char *error = NULL;
    int32_t status = latchet_events_subscribe((latchet_node)node, &stream, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return 0;
    }
    return (jlong)stream;
}

/* Returns the event JSON, or null when the event stream ended. */
JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_eventsNext(JNIEnv *env, jclass cls, jlong stream,
                                                                jint timeout_ms) {
    (void)cls;
    char *json = NULL;
    int32_t ended = 0;
    char *error = NULL;
    int32_t status = latchet_events_next((latchet_event_stream)stream, timeout_ms, &json, &ended, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    if (ended) {
        drop(json);
        return NULL;
    }
    jbyteArray result = make_bytes(env, json);
    drop(json);
    return result;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_eventsFree(JNIEnv *env, jclass cls, jlong stream) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_events_close((latchet_event_stream)stream, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_setPowerMode(JNIEnv *env, jclass cls, jlong node,
                                                            jint mode) {
    (void)cls;
    char *error = NULL;
    int32_t mapped;
    switch (mode) {
    case 1:
        mapped = LATCHET_POWER_FOREGROUND;
        break;
    case 2:
        mapped = LATCHET_POWER_BACKGROUND;
        break;
    case 3:
        mapped = LATCHET_POWER_SILENT;
        break;
    default:
        mapped = (int32_t)mode;
        break;
    }
    int32_t status = latchet_set_power_mode((latchet_node)node, mapped, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_networkChanged(JNIEnv *env, jclass cls, jlong node) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_network_changed((latchet_node)node, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_ping(JNIEnv *env, jclass cls, jlong node, jbyteArray target,
                                                    jint timeout_ms) {
    (void)cls;
    char *target_c = take_cstr(env, target);
    if (target_c == NULL) {
        throw_memory(env);
        return;
    }
    char *error = NULL;
    int32_t status = latchet_ping((latchet_node)node, target_c, timeout_ms, &error);
    free(target_c);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_mintChildKey(JNIEnv *env, jclass cls, jlong node,
                                                                  jbyteArray tags_json, jint ttl_secs,
                                                                  jint max_uses, jint timeout_ms) {
    (void)cls;
    char *tags = take_cstr(env, tags_json);
    if (tags == NULL) {
        throw_memory(env);
        return NULL;
    }
    char *json = NULL;
    char *error = NULL;
    int32_t status = latchet_mint_child_key((latchet_node)node, tags, (uint32_t)ttl_secs, (uint32_t)max_uses,
                                            timeout_ms, &json, &error);
    free(tags);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray result = make_bytes(env, json);
    if (json != NULL) {
        memset(json, 0, strlen(json));
    }
    drop(json);
    return result;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_revokeChildKey(JNIEnv *env, jclass cls, jlong node,
                                                              jbyteArray key_id_bytes, jint timeout_ms) {
    (void)cls;
    char *key_id = take_cstr(env, key_id_bytes);
    if (key_id == NULL) {
        throw_memory(env);
        return;
    }
    char *error = NULL;
    int32_t status = latchet_revoke_child_key((latchet_node)node, key_id, timeout_ms, &error);
    free(key_id);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT jbyteArray JNICALL Java_dev_latchet_Native_mintJoinToken(JNIEnv *env, jclass cls, jlong node,
                                                                   jbyteArray tags_json, jint ttl_secs,
                                                                   jint max_uses, jint timeout_ms) {
    (void)cls;
    char *tags = take_cstr(env, tags_json);
    if (tags == NULL) {
        throw_memory(env);
        return NULL;
    }
    char *token = NULL;
    char *error = NULL;
    int32_t status = latchet_mint_join_token((latchet_node)node, tags, (uint32_t)ttl_secs, (uint32_t)max_uses,
                                             timeout_ms, &token, &error);
    free(tags);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
        return NULL;
    }
    jbyteArray result = make_bytes(env, token);
    if (token != NULL) {
        memset(token, 0, strlen(token));
    }
    drop(token);
    return result;
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_streamWaitClosed(JNIEnv *env, jclass cls, jlong stream,
                                                                jint timeout_ms) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_stream_wait_closed((latchet_stream)stream, timeout_ms, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_streamEnd(JNIEnv *env, jclass cls, jlong stream) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_stream_end((latchet_stream)stream, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

JNIEXPORT void JNICALL Java_dev_latchet_Native_streamFree(JNIEnv *env, jclass cls, jlong stream) {
    (void)cls;
    char *error = NULL;
    int32_t status = latchet_stream_close((latchet_stream)stream, &error);
    if (status != LATCHET_OK) {
        throw_error(env, status, error);
    }
}

/* shutdown(2) on a stream descriptor: how is 0 read, 1 write, 2 both. */
JNIEXPORT jint JNICALL Java_dev_latchet_Native_shutdownFd(JNIEnv *env, jclass cls, jint fd, jint how) {
    (void)env;
    (void)cls;
    int mode = how == 0 ? SHUT_RD : (how == 1 ? SHUT_WR : SHUT_RDWR);
    return shutdown(fd, mode) == 0 ? 0 : errno;
}

/* close(2) on a descriptor no Java object owns yet. */
JNIEXPORT void JNICALL Java_dev_latchet_Native_closeFd(JNIEnv *env, jclass cls, jint fd) {
    (void)env;
    (void)cls;
    close(fd);
}

/*
 * A java.io.FileDescriptor that owns fd, for a desktop JVM. The platform class
 * on Android hides this field, which is why that build adopts the descriptor
 * with ParcelFileDescriptor instead.
 */
JNIEXPORT jobject JNICALL Java_dev_latchet_Native_fileDescriptor(JNIEnv *env, jclass cls, jint fd) {
    (void)cls;
    jclass type = (*env)->FindClass(env, "java/io/FileDescriptor");
    if (type == NULL) {
        return NULL;
    }
    jmethodID constructor = (*env)->GetMethodID(env, type, "<init>", "()V");
    jfieldID field = (*env)->GetFieldID(env, type, "fd", "I");
    if (constructor == NULL || field == NULL) {
        return NULL;
    }
    jobject object = (*env)->NewObject(env, type, constructor);
    if (object != NULL) {
        (*env)->SetIntField(env, object, field, fd);
    }
    return object;
}
