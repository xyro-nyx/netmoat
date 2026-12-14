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

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.service.quicksettings.TileService;
import android.util.Log;

import androidx.preference.PreferenceManager;

/**
 * Live active-DNS telemetry: provider, branch, endpoint, protocol, RTT and
 * the reason the current resolver was selected. Persisted in preferences so
 * the foreground notification, the QS tile and the DNS screen all read the
 * same state. This is the Java equivalent of a StateFlow<ActiveDnsState>.
 */
public class DnsTelemetry {
    private static final String TAG = "NetMoat.DnsTelemetry";

    public static final String PREF_LABEL = "dnstele_label";
    public static final String PREF_ENDPOINT = "dnstele_endpoint";
    public static final String PREF_PROTOCOL = "dnstele_protocol";
    public static final String PREF_RTT = "dnstele_rtt";
    public static final String PREF_REASON = "dnstele_reason";
    public static final String PREF_UPDATED = "dnstele_updated";
    public static final String PREF_QUERIES = "dnstele_queries";

    private static long queryWindowStart = 0;
    private static int queryWindowCount = 0;

    public static void update(Context context, String label, String endpoint,
                              String protocol, long rttMs, String reason) {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            prefs.edit()
                    .putString(PREF_LABEL, label == null ? "" : label)
                    .putString(PREF_ENDPOINT, endpoint == null ? "" : endpoint)
                    .putString(PREF_PROTOCOL, protocol == null ? "" : protocol)
                    .putLong(PREF_RTT, rttMs)
                    .putString(PREF_REASON, reason == null ? "" : reason)
                    .putLong(PREF_UPDATED, System.currentTimeMillis())
                    .apply();
        } catch (Throwable ex) {
            Log.w(TAG, "update " + ex);
        }
        requestTileUpdate(context);
    }

    /** Counts locally observed DNS queries in a rolling one-minute window. */
    public static synchronized int recordQuery(Context context) {
        long now = System.currentTimeMillis();
        if (now - queryWindowStart > 60000L) {
            queryWindowStart = now;
            queryWindowCount = 0;
        }
        queryWindowCount++;
        try {
            PreferenceManager.getDefaultSharedPreferences(context)
                    .edit().putInt(PREF_QUERIES, queryWindowCount).apply();
        } catch (Throwable ignored) {
        }
        return queryWindowCount;
    }

    public static String describe(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String label = prefs.getString(PREF_LABEL, "");
        if (label == null || label.isEmpty()) {
            String active = DnsCatalog.getActive(context);
            label = (active == null ? "System DNS" : active);
        }
        String protocol = prefs.getString(PREF_PROTOCOL, "");
        String endpoint = prefs.getString(PREF_ENDPOINT, "");
        long rtt = prefs.getLong(PREF_RTT, -1);

        StringBuilder sb = new StringBuilder();
        sb.append(label);
        if (protocol != null && !protocol.isEmpty())
            sb.append(" · ").append(protocol);
        if (endpoint != null && !endpoint.isEmpty())
            sb.append(" ").append(endpoint);
        if (rtt >= 0)
            sb.append(" · ").append(rtt).append(" ms");
        return sb.toString();
    }

    public static String describeWithReason(Context context) {
        String reason = PreferenceManager.getDefaultSharedPreferences(context)
                .getString(PREF_REASON, "");
        String base = describe(context);
        return (reason == null || reason.isEmpty() ? base : base + "\n" + reason);
    }

    /** Green < 40 ms, amber 40-100 ms, red > 100 ms, gray unknown. */
    public static int healthColor(Context context) {
        long rtt = PreferenceManager.getDefaultSharedPreferences(context).getLong(PREF_RTT, -1);
        if (rtt < 0)
            return 0xFF9E9E9E;
        if (rtt < 40)
            return 0xFF2E7D32;
        if (rtt <= 100)
            return 0xFFEF6C00;
        return 0xFFC62828;
    }

    private static void requestTileUpdate(Context context) {
        try {
            TileService.requestListeningState(context,
                    new ComponentName(context, ServiceTileMain.class));
        } catch (Throwable ignored) {
        }
    }
}
