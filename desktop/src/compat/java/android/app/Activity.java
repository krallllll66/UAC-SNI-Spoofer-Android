package android.app;

import android.content.ContextWrapper;

public class Activity extends ContextWrapper {
    private Application application;

    public Activity() {
        super(null);
    }

    public final void attach(Application application) {
        attachBaseContext(application);
        this.application = application;
    }

    public final Application getApplication() {
        return application;
    }

    public boolean isChangingConfigurations() {
        return false;
    }
}
