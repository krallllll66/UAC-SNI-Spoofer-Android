package android.app;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.os.IBinder;
import com.uacspoofer.desktop.runtime.ServiceHost;

public abstract class Service extends ContextWrapper {
    public static final int START_STICKY = 1;
    public static final int START_NOT_STICKY = 2;
    public static final int STOP_FOREGROUND_REMOVE = 1;
    public static final int STOP_FOREGROUND_DETACH = 2;

    private ServiceHost.Token token;

    public Service() {
        super(null);
    }

    public final void attach(Context base, ServiceHost.Token serviceToken) {
        token = serviceToken;
        attachBaseContext(base);
    }

    public void onCreate() {
    }

    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    public abstract IBinder onBind(Intent intent);

    public boolean onUnbind(Intent intent) {
        return false;
    }

    public void onTaskRemoved(Intent rootIntent) {
    }

    public void onDestroy() {
    }

    public final void stopSelf() {
        token.stop(-1);
    }

    public final void stopSelf(int startId) {
        token.stop(startId);
    }

    public final boolean stopSelfResult(int startId) {
        return token.stop(startId);
    }

    public final void startForeground(int id, Notification notification) {
        token.startForeground(id, notification);
    }

    public final void startForeground(int id, Notification notification, int foregroundServiceType) {
        token.startForeground(id, notification);
    }

    public final void stopForeground(int notificationBehavior) {
        token.stopForeground();
    }
}
