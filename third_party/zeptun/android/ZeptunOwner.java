package dev.zeptun;

import android.content.Context;
import android.net.ConnectivityManager;
import android.os.Build;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;

/** Implement on the active VpnService. Methods run on Zeptun workers.
 * Unknown owner is -1. Package visibility may restrict the list.
 * Shared UIDs can have multiple packages. Never pick the first as proof.
 */
public interface ZeptunOwner {
    int PROXY = 0, DIRECT = 1, DROP = 2, REJECT = 3;
    boolean needsAppRules();
    int judgeApp(int protocol, InetSocketAddress local, InetSocketAddress remote,
                 int uid, String[] packages);

    default int zeptunJudgeOwner(int protocol, byte[] src, int sport, byte[] dst, int dport) {
        if (!needsAppRules()) return PROXY;
        Context service = (Context) this;
        final InetSocketAddress local, remote;
        try {
            local = new InetSocketAddress(InetAddress.getByAddress(src), sport);
            remote = new InetSocketAddress(InetAddress.getByAddress(dst), dport);
        } catch (UnknownHostException e) {
            return DROP;
        }
        int uid = -1;
        String[] names = null;
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                ConnectivityManager cm = service.getSystemService(ConnectivityManager.class);
                if (cm != null) uid = cm.getConnectionOwnerUid(protocol, local, remote);
                if (uid >= 0) names = service.getPackageManager().getPackagesForUid(uid);
            } catch (SecurityException | IllegalArgumentException ignored) {
                // Use the router's unknown-owner or unavailable-package policy.
            }
        }
        return judgeApp(protocol, local, remote, uid, names == null ? new String[0] : names);
    }
}
