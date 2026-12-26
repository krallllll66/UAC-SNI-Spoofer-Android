package android.net;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import com.uacspoofer.desktop.net.DesktopTunnel;
import com.uacspoofer.desktop.net.underlay.UnderlaySockets;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Socket;

public class VpnService extends Service {
    public static final String SERVICE_INTERFACE = "android.net.VpnService";

    public static Intent prepare(Context context) {
        return null;
    }

    public boolean protect(int socket) {
        return true;
    }

    public boolean protect(Socket socket) {
        try {
            UnderlaySockets.INSTANCE.protect(socket);
            return true;
        } catch (IOException noNetwork) {
            return false;
        }
    }

    public boolean protect(DatagramSocket socket) {
        return true;
    }

    public boolean setUnderlyingNetworks(Network[] networks) {
        return true;
    }

    public void onRevoke() {
        stopSelf();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    public class Builder {
        private String session = "";

        public Builder setSession(String session) { this.session = session; return this; }
        public Builder setMtu(int mtu) { return this; }
        public Builder setBlocking(boolean blocking) { return this; }
        public Builder setMetered(boolean metered) { return this; }
        public Builder setUnderlyingNetworks(Network[] networks) { return this; }
        public Builder addAddress(String address, int prefixLength) { return this; }
        public Builder addRoute(String address, int prefixLength) { return this; }
        public Builder addDnsServer(String address) { return this; }
        public Builder allowFamily(int family) { return this; }
        public Builder addAllowedApplication(String packageName) { return this; }
        public Builder addDisallowedApplication(String packageName) { return this; }

        public ParcelFileDescriptor establish() {
            return ParcelFileDescriptor.owning(DesktopTunnel.INSTANCE.open(session));
        }
    }
}
