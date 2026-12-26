package android.app;

import android.content.Context;
import android.content.ContextWrapper;

public class Application extends ContextWrapper {
    public Application() {
        super(null);
    }

    public static String getProcessName() {
        return "com.uacspoofer.mobile";
    }

    public final void attach(Context base) {
        attachBaseContext(base);
    }

    @Override
    public Context getApplicationContext() {
        return this;
    }

    public void onCreate() {
    }
}
