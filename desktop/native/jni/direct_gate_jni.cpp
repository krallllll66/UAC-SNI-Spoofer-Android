#include <jni.h>

#include <cstdint>

extern "C" {
int64_t direct_gate_pipe_open(const char* name);
int32_t direct_gate_pipe_serve(int64_t id, uint32_t pid, int32_t port);
void direct_gate_pipe_close(int64_t id);
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_uacspoofer_mobile_engine_direct_GatePipe_nativeOpen(JNIEnv* env, jclass, jstring name) {
    if (name == nullptr) return -1;
    const char* text = env->GetStringUTFChars(name, nullptr);
    if (text == nullptr) return -1;
    const jlong id = direct_gate_pipe_open(text);
    env->ReleaseStringUTFChars(name, text);
    return id;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_uacspoofer_mobile_engine_direct_GatePipe_nativeServe(JNIEnv*, jclass, jlong id, jint pid, jint port) {
    return direct_gate_pipe_serve(id, static_cast<uint32_t>(pid), port);
}

extern "C" JNIEXPORT void JNICALL
Java_com_uacspoofer_mobile_engine_direct_GatePipe_nativeClose(JNIEnv*, jclass, jlong id) {
    direct_gate_pipe_close(id);
}
