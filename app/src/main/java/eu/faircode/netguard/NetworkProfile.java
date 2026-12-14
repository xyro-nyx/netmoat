package eu.faircode.netguard;

/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2026 by Marcel Bokhorst (M66B)
*/

import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.net.NetworkInterface;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;

/**
 * Carrier-neutral network profile engine:
 * - Metered 4G/LTE saver
 * - True unlimited 5G
 * - Capped 5G with fair-usage cap, alerts, throttling / metered fallback
 * - Session exemption and hotspot policy
 */
public class NetworkProfile {
    private static final String TAG = "NetGuard.Network";

    public static final String MODE_AUTO = "auto";
    public static final String MODE_UNLIMITED_5G = "unlimited5g";
    public static final String MODE_CAPPED_5G = "capped5g";
    public static final String MODE_METERED_4G = "metered4g";

    public static final String ACTION_WARN = "warn";
    public static final String ACTION_THROTTLE = "throttle";
    public static final String ACTION_METERED = "metered";

    public static final String PREF_MODE = "nm_mode";
    public static final String PREF_CAP_GB = "nm_cap_gb";
    public static final String PREF_CYCLE_DAY = "nm_cycle_day";
    public static final String PREF_ACTION = "nm_action";
    public static final String PREF_SESSION_EXEMPT = "nm_session_exempt";
    public static final String PREF_HOTSPOT_ALLOW = "nm_hotspot_allow";
    public static final String PREF_BENCHMARK = "dns_benchmark";

    private static final long GB = 1024L * 1024 * 1024;

    public static class Status {
        public String configured = MODE_AUTO;
        public String mode = MODE_METERED_4G;
        public boolean fiveg = false;
        public boolean metered = true;
        public boolean capped = false;
        public boolean unlimited = false;

        public long cap = 0;
        public long used = 0;
        public int percent = 0;
        public int level = 0; // 0 ok, 1 warning, 2 limit

        public String action = ACTION_WARN;
        public boolean sessionExempt = true;
        public boolean hotspotAllow = false;
        public boolean tethering = false;

        public String periodText = null;

        public boolean limitReached() {
            return capped && cap > 0 && used >= cap;
        }

        public boolean throttled() {
            return limitReached() && !ACTION_WARN.equals(action);
        }

        public boolean fallbackMetered() {
            return limitReached() && ACTION_METERED.equals(action);
        }

        public boolean hotspotBlocked() {
            return capped && tethering && !hotspotAllow;
        }
    }

    public static Status getStatus(Context context) {
        Status status = new Status();

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        status.configured = prefs.getString(PREF_MODE, MODE_AUTO);
        status.action = prefs.getString(PREF_ACTION, ACTION_WARN);
        status.sessionExempt = prefs.getBoolean(PREF_SESSION_EXEMPT, false);
        status.hotspotAllow = prefs.getBoolean(PREF_HOTSPOT_ALLOW, false);

        status.fiveg = is5G(context);
        status.metered = Util.isMeteredNetwork(context);

        String mode;
        if (MODE_UNLIMITED_5G.equals(status.configured) ||
                MODE_CAPPED_5G.equals(status.configured) ||
                MODE_METERED_4G.equals(status.configured))
            mode = status.configured;
        else {
            if (status.fiveg && !status.metered)
                mode = MODE_UNLIMITED_5G;
            else if (status.fiveg)
                mode = MODE_CAPPED_5G;
            else
                mode = MODE_METERED_4G;
        }
        status.mode = mode;

        // A capped profile without a cap behaves like a metered profile
        long capGb = getCapGb(context);
        status.cap = capGb * GB;
        status.capped = MODE_CAPPED_5G.equals(mode);
        status.unlimited = MODE_UNLIMITED_5G.equals(mode);

        if (status.capped) {
            status.used = getCycleUsage(context, prefs);
            status.percent = (status.cap > 0
                    ? (int) Math.min(100, 100L * status.used / status.cap)
                    : 0);

            boolean a80 = prefs.getBoolean("nm_alert_80", true);
            boolean a95 = prefs.getBoolean("nm_alert_95", true);
            boolean a100 = prefs.getBoolean("nm_alert_100", true);
            if (status.used >= status.cap && a100)
                status.level = 2;
            else if (status.used * 100 >= status.cap * 95 && a95)
                status.level = 2;
            else if (status.used * 100 >= status.cap * 80 && a80)
                status.level = 1;
        }

        status.tethering = isTethering();

        status.periodText = String.format(Locale.getDefault(), "%d%%",
                (status.cap > 0 ? status.percent : 0));

        return status;
    }

    public static long getCapGb(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String value = prefs.getString(PREF_CAP_GB, "300");
        try {
            double gb = Double.parseDouble(value.trim());
            if (gb <= 0)
                return 0;
            return (long) Math.round(gb);
        } catch (Throwable ex) {
            return 300;
        }
    }

    public static void setCapGb(Context context, long gb) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().putString(PREF_CAP_GB, Long.toString(Math.max(1, gb))).apply();
    }

    public static long getCycleUsage(Context context, SharedPreferences prefs) {
        try {
            NetworkStatsManager nsm = (NetworkStatsManager) context.getSystemService(Context.NETWORK_STATS_SERVICE);
            if (nsm == null)
                return 0;
            int cycle = 1;
            try {
                cycle = Integer.parseInt(prefs.getString(PREF_CYCLE_DAY, "1").trim());
            } catch (Throwable ignored) {
            }
            long now = System.currentTimeMillis();
            long start = DataPlan.getMonthStart(now, cycle);
            String subscriber = DataPlan.getSubscriberId(context);
            return DataPlan.queryMobile(nsm, subscriber, start, now, null);
        } catch (Throwable ex) {
            Log.w(TAG, "Usage " + ex);
            return 0;
        }
    }

    public static int getCycleDay(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        try {
            int day = Integer.parseInt(prefs.getString(PREF_CYCLE_DAY, "1").trim());
            return Math.max(1, Math.min(31, day));
        } catch (Throwable ex) {
            return 1;
        }
    }

    public static boolean is5G(Context context) {
        try {
            TelephonyManager tm = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm == null)
                return false;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                int type = tm.getDataNetworkType();
                return (type == TelephonyManager.NETWORK_TYPE_NR);
            }
        } catch (Throwable ex) {
            Log.w(TAG, "5G detect " + ex);
        }
        return false;
    }

    /** Detects an active personal hotspot / USB / Bluetooth tethering without root. */
    public static boolean isTethering() {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                String name = ni.getName();
                if (name == null)
                    continue;
                boolean tether = (name.equals("ap0") || name.startsWith("ap") ||
                        name.startsWith("swlan") || name.startsWith("softap") ||
                        name.startsWith("rndis") || name.startsWith("usb") ||
                        name.startsWith("bt-pan") || name.startsWith("bnep"));
                if (tether && ni.isUp() && !ni.isLoopback())
                    return true;
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Tether detect " + ex);
        }
        return false;
    }

    public static String modeName(Context context, String mode) {
        if (MODE_UNLIMITED_5G.equals(mode))
            return context.getString(R.string.nm_mode_unlimited);
        if (MODE_CAPPED_5G.equals(mode))
            return context.getString(R.string.nm_mode_capped);
        if (MODE_METERED_4G.equals(mode))
            return context.getString(R.string.nm_mode_metered);
        return context.getString(R.string.nm_mode_auto);
    }

    public static String actionName(Context context, String action) {
        if (ACTION_THROTTLE.equals(action))
            return context.getString(R.string.nm_action_throttle);
        if (ACTION_METERED.equals(action))
            return context.getString(R.string.nm_action_metered);
        return context.getString(R.string.nm_action_warn);
    }

    /** UIDs that must always keep working: telephony, SMS/MMS, emergency alerts. */
    public static java.util.Set<Integer> getEssentialUids(Context context) {
        java.util.Set<Integer> uids = new java.util.HashSet<>();
        String[] packages = {
                "com.android.phone",
                "com.android.services.telephony",
                "com.android.server.telecom",
                "com.google.android.dialer",
                "com.android.dialer",
                "com.android.incallui",
                "com.android.mms",
                "com.android.messaging",
                "com.google.android.apps.messaging",
                "com.android.cellbroadcastreceiver",
                "com.google.android.cellbroadcastreceiver",
                "com.android.cellbroadcastservice",
                "com.android.providers.telephony",
                "com.android.bluetooth"
        };
        for (String pkg : packages) {
            try {
                uids.add(context.getPackageManager().getApplicationInfo(pkg, 0).uid);
            } catch (Throwable ignored) {
            }
        }
        return uids;
    }
}
