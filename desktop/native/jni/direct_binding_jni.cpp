#include "core_binding.h"

extern "C" int32_t direct_set_binding(int32_t index, const char* ip4, const char* ip6, const char* dns);

extern "C" JNIEXPORT jint JNICALL
Java_com_uacspoofer_mobile_engine_CoreBinding_nativeSetDirect(
    JNIEnv* env, jclass, jint index, jstring ip4, jstring ip6, jstring dns) {
    return direct_set_binding(index, JniText(env, ip4).chars, JniText(env, ip6).chars, JniText(env, dns).chars);
}
