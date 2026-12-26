package android.content;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.content.res.Configuration;
import android.content.res.Resources;
import java.io.File;
import java.util.concurrent.Executor;

public class ContextWrapper extends Context {
    private Context base;

    public ContextWrapper(Context base) {
        this.base = base;
    }

    protected void attachBaseContext(Context newBase) {
        if (base != null) throw new IllegalStateException("Base context already set");
        base = newBase;
    }

    public Context getBaseContext() {
        return base;
    }

    @Override public Context getApplicationContext() { return base.getApplicationContext(); }
    @Override public String getPackageName() { return base.getPackageName(); }
    @Override public PackageManager getPackageManager() { return base.getPackageManager(); }
    @Override public ApplicationInfo getApplicationInfo() { return base.getApplicationInfo(); }
    @Override public ContentResolver getContentResolver() { return base.getContentResolver(); }
    @Override public Resources getResources() { return base.getResources(); }
    @Override public AssetManager getAssets() { return base.getAssets(); }
    @Override public Executor getMainExecutor() { return base.getMainExecutor(); }
    @Override public File getDataDir() { return base.getDataDir(); }
    @Override public File getFilesDir() { return base.getFilesDir(); }
    @Override public File getCacheDir() { return base.getCacheDir(); }
    @Override public File getNoBackupFilesDir() { return base.getNoBackupFilesDir(); }
    @Override public File getExternalCacheDir() { return base.getExternalCacheDir(); }
    @Override public File getExternalFilesDir(String type) { return base.getExternalFilesDir(type); }
    @Override public File getDir(String name, int mode) { return base.getDir(name, mode); }
    @Override public SharedPreferences getSharedPreferences(String name, int mode) { return base.getSharedPreferences(name, mode); }
    @Override public Object getSystemService(String name) { return base.getSystemService(name); }
    @Override public String getSystemServiceName(Class<?> serviceClass) { return base.getSystemServiceName(serviceClass); }
    @Override public Context createConfigurationContext(Configuration configuration) { return base.createConfigurationContext(configuration); }
    @Override public void startActivity(Intent intent) { base.startActivity(intent); }
    @Override public ComponentName startService(Intent service) { return base.startService(service); }
    @Override public ComponentName startForegroundService(Intent service) { return base.startForegroundService(service); }
    @Override public boolean stopService(Intent service) { return base.stopService(service); }
    @Override public boolean bindService(Intent service, ServiceConnection connection, int flags) { return base.bindService(service, connection, flags); }
    @Override public void unbindService(ServiceConnection connection) { base.unbindService(connection); }
    @Override public Intent registerReceiver(BroadcastReceiver receiver, IntentFilter filter) { return base.registerReceiver(receiver, filter); }
    @Override public void unregisterReceiver(BroadcastReceiver receiver) { base.unregisterReceiver(receiver); }
    @Override public void sendBroadcast(Intent intent) { base.sendBroadcast(intent); }
}
