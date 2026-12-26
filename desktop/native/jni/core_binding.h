#pragma once

#include <jni.h>

#include <cstdint>

struct JniText {
    JniText(JNIEnv* env, jstring value)
        : env(env), value(value), chars(value ? env->GetStringUTFChars(value, nullptr) : nullptr) {}
    ~JniText() {
        if (chars != nullptr) env->ReleaseStringUTFChars(value, chars);
    }
    JniText(const JniText&) = delete;
    JniText& operator=(const JniText&) = delete;

    JNIEnv* env;
    jstring value;
    const char* chars;
};
