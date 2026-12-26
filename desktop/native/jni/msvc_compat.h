#pragma once

#include <jni.h>

#define AttachCurrentThread(env, args) AttachCurrentThread(reinterpret_cast<void**>(env), args)

#define __attribute__(attributes)

#pragma warning(disable : 4551)
