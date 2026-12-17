// SPDX-License-Identifier: Apache-2.0
#include <jni.h>
#include <sys/socket.h>
#include "latchet_packet.h"

// The descriptor belongs to the pump until detach has drained the callback.
static int32_t output(void *context, const uint8_t *bytes, size_t len) {
    return send((int)(intptr_t)context, bytes, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}

static latchet_node node_handle(JNIEnv *env, jobject node) {
    jfieldID field = (*env)->GetFieldID(env, (*env)->GetObjectClass(env, node), "handle", "J");
    return field ? (*env)->GetLongField(env, node, field) : 0;
}

#define JNI(name) JNIEXPORT JNICALL Java_dev_latchet_phone_Packet_##name
jlong JNI(attach)(JNIEnv *env, jobject self, jobject node, jint fd) {
    (void)self;
    latchet_packet handle = 0;
    latchet_packet_attach(node_handle(env, node), output, (void *)(intptr_t)fd, &handle, NULL);
    return handle;
}

jstring JNI(config)(JNIEnv *env, jobject self, jobject node) {
    (void)self;
    char *json = NULL;
    if (latchet_packet_config_json(node_handle(env, node), &json, NULL)) return NULL;
    jstring result = (*env)->NewStringUTF(env, json);
    latchet_string_free(json);
    return result;
}

void JNI(input)(JNIEnv *env, jobject self, jlong handle, jbyteArray data, jint len) {
    (void)self;
    if (len <= 0 || len > (*env)->GetArrayLength(env, data)) return;
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) return;
    latchet_packet_input(handle, (uint8_t *)bytes, len, NULL);
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
}

void JNI(detach)(JNIEnv *env, jobject self, jlong handle) {
    (void)env;
    (void)self;
    latchet_packet_detach(handle, NULL);
}
