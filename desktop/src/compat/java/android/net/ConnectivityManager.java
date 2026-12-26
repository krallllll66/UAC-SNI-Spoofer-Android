package android.net;

import com.uacspoofer.desktop.runtime.WindowsNetworks;

public class ConnectivityManager {
    public static class NetworkCallback {
        public void onAvailable(Network network) {
        }

        public void onLost(Network network) {
        }

        public void onCapabilitiesChanged(Network network, NetworkCapabilities networkCapabilities) {
        }

        public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
        }
    }

    private final WindowsNetworks networks;

    public ConnectivityManager(WindowsNetworks networks) {
        this.networks = networks;
    }

    public Network getActiveNetwork() {
        return networks.getActive();
    }

    public Network[] getAllNetworks() {
        return networks.all();
    }

    public NetworkCapabilities getNetworkCapabilities(Network network) {
        return network == null ? null : networks.capabilities(network);
    }

    public LinkProperties getLinkProperties(Network network) {
        return network == null ? null : networks.links(network);
    }

    public void registerNetworkCallback(NetworkRequest request, NetworkCallback callback) {
        networks.register(request, callback);
    }

    public void registerDefaultNetworkCallback(NetworkCallback callback) {
        networks.register(null, callback);
    }

    public void unregisterNetworkCallback(NetworkCallback callback) {
        networks.unregister(callback);
    }

    public boolean bindProcessToNetwork(Network network) {
        return network == null || network.equals(networks.getActive());
    }
}
