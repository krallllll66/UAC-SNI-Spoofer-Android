package com.uacspoofer.desktop.ui;

import androidx.compose.foundation.ScrollKt;
import androidx.compose.foundation.ScrollState;
import androidx.compose.foundation.gestures.FlingBehavior;
import androidx.compose.ui.Modifier;
import androidx.compose.ui.graphics.Canvas;
import androidx.compose.ui.graphics.SkiaBackedCanvas_skikoKt;

public final class ComposeBridge {
    private ComposeBridge() {
    }

    public static org.jetbrains.skia.Canvas skiaCanvas(Canvas canvas) {
        return SkiaBackedCanvas_skikoKt.getNativeCanvas(canvas);
    }

    public static Modifier horizontalScroll(
            Modifier modifier, ScrollState state, boolean enabled, FlingBehavior fling, boolean reverse) {
        return ScrollKt.horizontalScroll(modifier, state, enabled, fling, reverse);
    }
}
