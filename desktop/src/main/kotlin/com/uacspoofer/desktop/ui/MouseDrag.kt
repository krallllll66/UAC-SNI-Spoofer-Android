package com.uacspoofer.desktop.ui

import java.lang.reflect.Field
import sun.misc.Unsafe

internal object MouseDrag {
    private const val GESTURES = "androidx.compose.foundation.gestures"

    private const val SLOP = 6f / 18f

    private val anyPointer: (Any?) -> Boolean = { true }

    val installed: Boolean by lazy {
        runCatching {
            val unsafe = Unsafe::class.java.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null) as Unsafe
            val mayDrag = staticField("$GESTURES.ScrollableKt", "CanDragCalculation")
            val slop = staticField("$GESTURES.DragGestureDetectorKt", "mouseToTouchSlopRatio")
            check(mayDrag.type == Function1::class.java && slop.type == Float::class.javaPrimitiveType)
            unsafe.putFloat(unsafe.staticFieldBase(slop), unsafe.staticFieldOffset(slop), SLOP)
            unsafe.putObjectVolatile(unsafe.staticFieldBase(mayDrag), unsafe.staticFieldOffset(mayDrag), anyPointer)
        }.isSuccess
    }

    private fun staticField(owner: String, name: String): Field = Class.forName(owner).getDeclaredField(name)
}
