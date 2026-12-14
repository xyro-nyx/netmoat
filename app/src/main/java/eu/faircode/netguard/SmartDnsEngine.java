package eu.faircode.netguard;

/*
    This file is part of NetMoat.

    NetMoat is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetMoat is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetMoat.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2026 by Marcel Bokhorst (M66B)
    NetMoat modifications Copyright 2026 by NetMoat contributors
*/

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Smart auto-switch DNS engine.
 *
 * Modes:
 *  - speed:    lowest RTT across the pre-loaded catalog + carrier DNS.
 *  - security: malware/phishing filtering branches first (Quad9, Cloudflare
 *              Security, Control D), fastest encrypted endpoint wins.
 *  - privacy:  zero-log branches only (Cloudflare, Quad9, Mullvad, custom
 *              DoH); never falls back to carrier DNS unless the user enabled
 *              the captive-portal fallback toggle.
 *
 * Benchmarks run on network changes, on service start and on demand
 * ("Switch now"), throttled to once per minute. If every candidate times
 * out (captive portal, handover), Speed/Security fall back to the physical
 * network's carrier/router DNS from LinkProperties so connectivity recovers.
 */
public class SmartDnsEngine {
    private static final String TAG = "NetMoat.SmartDns";

    public static final String PREF_MODE = "dns_smart_mode";
    public static final String PREF_CAPTIVE_FALLBACK = "dns_captive_fallback";
    public static final String PREF_LAST_RUN = "dns_smart_last_run";

    public static final String MODE_OFF = "off";
    public static final String MODE_SPEED = "speed";
    public static final String MODE_SECURITY = "security";
    public static final String MODE_PRIVACY = "privacy";

    private static volatile boolean running = false;

    public static String getMode(Context context) {
        return PreferenceManager.getDefaultSharedPreferences(context)
                .getString(PREF_MODE, MODE_OFF);
    }

    public static void setMode(Context context, String mode) {
        PreferenceManager.getDefaultSharedPreferences(context)
                .edit().putString(PREF_MODE, mode).apply();
        if (!MODE_OFF.equals(mode))
            runAsync(context, "mode changed", true);
    }

    /** Throttled trigger used by the VPN service on network changes. */
    public static void maybeRun(Context context, String reason) {
        if (MODE_OFF.equals(getMode(context)))
            return;
        long last = PreferenceManager.getDefaultSharedPreferences(context)
                .getLong(PREF_LAST_RUN, 0);
        if (System.currentTimeMillis() - last < 60000L)
            return;
        runAsync(context, reason, false);
    }

    public static void runAsync(final Context context, final String reason, final boolean force) {
        if (running)
            return;
        running = true;
        new Thread(() -> {
            try {
                run(context, reason);
            } catch (Throwable ex) {
                Log.w(TAG, "run " + ex);
            } finally {
                running = false;
            }
        }, "NetMoat.SmartDns").start();
    }

    private static void run(Context context, String reason) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().putLong(PREF_LAST_RUN, System.currentTimeMillis()).apply();

        String mode = getMode(context);
        List<DnsCatalog.Branch> candidates = candidatesFor(mode);
        if (candidates.isEmpty()) {
            Log.i(TAG, "No candidates for mode=" + mode);
            return;
        }

        ExecutorService pool = Executors.newFixedThreadPool(4);
        List<Future<Long>> futures = new ArrayList<>();
        for (final DnsCatalog.Branch branch : candidates)
            futures.add(pool.submit(new Callable<Long>() {
                @Override
                public Long call() {
                    return DnsCatalog.measure(branch);
                }
            }));

        DnsCatalog.Branch best = null;
        long bestRtt = Long.MAX_VALUE;
        for (int i = 0; i < candidates.size(); i++) {
            long rtt;
            try {
                rtt = futures.get(i).get(10, TimeUnit.SECONDS);
            } catch (Throwable ex) {
                rtt = -1;
            }
            Log.i(TAG, "candidate " + candidates.get(i).provider + "/" +
                    candidates.get(i).name + " rtt=" + rtt);
            if (rtt >= 0 && rtt < bestRtt) {
                bestRtt = rtt;
                best = candidates.get(i);
            }
        }
        pool.shutdownNow();

        String networkLabel = networkLabel(context);

        if (best == null) {
            // Everything timed out: captive portal or handover. Fail open to
            // the physical network's DNS via LinkProperties (carrier/router).
            boolean captiveOk = prefs.getBoolean(PREF_CAPTIVE_FALLBACK, true);
            if (MODE_PRIVACY.equals(mode) && !captiveOk) {
                DnsTelemetry.update(context, "Privacy DNS (previous)", "",
                        "DoH/DoT", -1,
                        "All resolvers timed out; holding previous (privacy mode)");
                return;
            }
            DnsCatalog.clear(context);
            DnsTelemetry.update(context, "Carrier DNS", carrierDns(context),
                    "UDP", -1, "Failover: carrier DNS (" + reason + ")");
            Log.i(TAG, "All DNS candidates timed out, carrier DNS fallback");
            return;
        }

        String protocol = (best.doh != null ? "DoH"
                : (best.dot != null ? "DoT" : "UDP"));
        String endpoint = (best.ip4.length > 0 ? best.ip4[0]
                : (best.doh != null ? best.doh : best.dot));

        DnsCatalog.apply(context, best);
        DnsTelemetry.update(context, best.provider + " — " + best.name, endpoint,
                protocol, bestRtt,
                "Auto-Selected: fastest on " + networkLabel + " (" + bestRtt + " ms)");

        Log.i(TAG, "Selected " + best.provider + "/" + best.name + " rtt=" + bestRtt +
                " protocol=" + protocol + " reason=" + reason);
    }

    static List<DnsCatalog.Branch> candidatesFor(String mode) {
        List<DnsCatalog.Branch> all = DnsCatalog.getBranches();
        List<DnsCatalog.Branch> result = new ArrayList<>();
        if (MODE_SPEED.equals(mode)) {
            return all;
        } else if (MODE_SECURITY.equals(mode)) {
            for (DnsCatalog.Branch b : all) {
                String text = (b.provider + " " + b.name).toLowerCase();
                if (text.contains("security") || text.contains("malware") ||
                        text.contains("phishing") || text.contains("quad9"))
                    result.add(b);
            }
        } else if (MODE_PRIVACY.equals(mode)) {
            for (DnsCatalog.Branch b : all) {
                String p = b.provider.toLowerCase();
                if (p.contains("cloudflare") && !b.name.toLowerCase().contains("family") ||
                        p.contains("quad9") || p.contains("mullvad"))
                    result.add(b);
            }
        }
        if (result.isEmpty())
            result.addAll(all);
        return result;
    }

    private static String carrierDns(Context context) {
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null && cm.getLinkProperties(active) != null &&
                        !cm.getLinkProperties(active).getDnsServers().isEmpty())
                    return cm.getLinkProperties(active).getDnsServers().get(0)
                            .getHostAddress();
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    static String networkLabel(Context context) {
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    context.getSystemService(Context.CONNECTIVITY_SERVICE);
            Network active = (cm == null ? null : cm.getActiveNetwork());
            boolean wifi = false;
            if (active != null && cm != null) {
                android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                wifi = caps != null && caps.hasTransport(
                        android.net.NetworkCapabilities.TRANSPORT_WIFI);
            }
            if (wifi)
                return "Wi-Fi";
            String gen = Util.getNetworkGeneration(context);
            if (gen != null && !gen.isEmpty())
                return gen;
        } catch (Throwable ignored) {
        }
        return "current network";
    }
}
