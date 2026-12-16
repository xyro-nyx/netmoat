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
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Process;
import android.util.Log;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Heuristic detection of unusual, spyware-like mobile data use.
 * Runs on the VPN service thread and feeds notifications with actions.
 */
public class SuspiciousScanner {
    private static final String TAG = "NetGuard.Scanner";

    private static final long DAY = 24 * 3600 * 1000L;
    private static final long MB = 1024 * 1024;

    public static final int MIN_SCORE = 3;

    private static final String[] TRUSTED_INSTALLERS = {
            "com.android.vending",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.miui.packageinstaller",
            "com.samsung.android.packageinstaller"
    };

    public static class Alert {
        public int uid;
        public String packageName;
        public String label;
        public long today;
        public long todayRx;
        public long todayTx;
        public long week;
        public long lastUsed;
        public final List<String> flags = new ArrayList<>();
        public int score = 0;
    }

    public static List<Alert> scan(Context context) {
        List<Alert> alerts = new ArrayList<>();

        if (!Util.hasUsageAccess(context))
            return alerts;

        NetworkStatsManager nsm = (NetworkStatsManager) context.getSystemService(Context.NETWORK_STATS_SERVICE);
        if (nsm == null)
            return alerts;

        long now = System.currentTimeMillis();
        String subscriber = DataPlan.getSubscriberId(context);

        // Today with direction, previous six days totals
        Map<Integer, long[]> today = new HashMap<>();
        DataPlan.queryMobileSplit(nsm, subscriber,
                DataPlan.getDayStart(now), now, today);

        Map<Integer, long[]> week = new HashMap<>();
        for (int i = 1; i <= 6; i++) {
            long start = DataPlan.getDayStart(now - i * DAY);
            Map<Integer, Long> day = new HashMap<>();
            DataPlan.queryMobile(nsm, subscriber, start, start + DAY, day);
            for (Map.Entry<Integer, Long> entry : day.entrySet()) {
                long[] value = week.get(entry.getKey());
                if (value == null) {
                    value = new long[1];
                    week.put(entry.getKey(), value);
                }
                value[0] += entry.getValue();
            }
        }

        // Last used per package
        Map<Integer, Long> lastUsed = new HashMap<>();
        try {
            UsageStatsManager usm = (UsageStatsManager) context.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm != null) {
                List<UsageStats> stats = usm.queryUsageStats(
                        UsageStatsManager.INTERVAL_DAILY, now - 30 * DAY, now);
                if (stats != null)
                    for (UsageStats stat : stats) {
                        int uid = getUid(context, stat.getPackageName());
                        if (uid >= 0) {
                            Long old = lastUsed.get(uid);
                            lastUsed.put(uid, Math.max(old == null ? 0 : old, stat.getLastTimeUsed()));
                        }
                    }
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Usage stats " + ex);
        }

        PackageManager pm = context.getPackageManager();

        // VPN apps carry the whole tunnel's traffic on sockets that bypass every
        // VPN, so no firewall can block them: never alert on them
        Set<Integer> vpnUids = new HashSet<>();
        try {
            for (ResolveInfo ri : pm.queryIntentServices(new Intent("android.net.VpnService"), 0))
                if (ri.serviceInfo != null) {
                    int vuid = getUid(context, ri.serviceInfo.packageName);
                    if (vuid >= 0)
                        vpnUids.add(vuid);
                }
        } catch (Throwable ex) {
            Log.w(TAG, "VPN apps " + ex);
        }

        for (Map.Entry<Integer, long[]> entry : today.entrySet()) {
            int uid = entry.getKey();
            if (uid < 10000)
                continue;
            if (uid == Process.myUid() || vpnUids.contains(uid))
                continue;

            long[] dir = entry.getValue();
            long rx = dir[0];
            long tx = dir[1];
            long total = rx + tx;
            if (total < 2 * MB)
                continue;

            String[] packages = pm.getPackagesForUid(uid);
            if (packages == null || packages.length == 0)
                continue;
            String pkg = packages[0];

            ApplicationInfo info;
            long firstInstall = 0;
            try {
                info = pm.getApplicationInfo(pkg, 0);
                firstInstall = pm.getPackageInfo(pkg, 0).firstInstallTime;
            } catch (PackageManager.NameNotFoundException ex) {
                continue;
            }

            boolean system = ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
            if (system)
                continue;

            long[] prev = week.get(uid);
            long prev6 = (prev == null ? 0 : prev[0]);
            double prevAvg = prev6 / 6.0;
            long used = lastUsed.containsKey(uid) ? lastUsed.get(uid) : 0;

            Alert alert = new Alert();
            alert.uid = uid;
            alert.packageName = pkg;
            try {
                alert.label = info.loadLabel(pm).toString();
            } catch (Throwable ex) {
                alert.label = pkg;
            }
            alert.today = total;
            alert.todayRx = rx;
            alert.todayTx = tx;
            alert.week = total + prev6;
            alert.lastUsed = used;

            // Sudden spike compared to its own baseline
            if (total > 20 * MB && total > Math.max(3 * prevAvg, 5 * MB)) {
                alert.flags.add(context.getString(R.string.flag_spike, DataPlan.formatBytes(total)));
                alert.score += 3;
            }

            // Upload heavy
            if (tx > 5 * MB && tx > 2.5 * rx) {
                int percent = (int) (100L * tx / Math.max(1, total));
                alert.flags.add(context.getString(R.string.flag_upload, percent));
                alert.score += 2;
            }

            // Not opened for days but still sending
            if (used > 0 && now - used > 3 * DAY && total > 5 * MB) {
                alert.flags.add(context.getString(R.string.flag_idle,
                        (int) ((now - used) / DAY), DataPlan.formatBytes(tx)));
                alert.score += 2;
            }

            // Newly installed
            if (firstInstall > now - 7 * DAY && total > 2 * MB) {
                alert.flags.add(context.getString(R.string.flag_new));
                alert.score += 2;
            }

            // Sideloaded
            try {
                String installer = pm.getInstallSourceInfo(pkg).getInstallingPackageName();
                if (installer != null && !isTrustedInstaller(installer) && total > 2 * MB) {
                    alert.flags.add(context.getString(R.string.flag_sideload));
                    alert.score += 2;
                }
            } catch (Throwable ignored) {
            }

            // Only active in the background
            if (total > 20 * MB && (used == 0 || now - used > 12 * 3600 * 1000L)) {
                alert.flags.add(context.getString(R.string.flag_background));
                alert.score += 2;
            }

            // Hidden from the launcher
            try {
                if (pm.getLaunchIntentForPackage(pkg) == null && total > 2 * MB) {
                    alert.flags.add(context.getString(R.string.flag_hidden));
                    alert.score += 1;
                }
            } catch (Throwable ignored) {
            }

            if (alert.score >= MIN_SCORE)
                alerts.add(alert);
        }

        return alerts;
    }

    private static boolean isTrustedInstaller(String installer) {
        for (String trusted : TRUSTED_INSTALLERS)
            if (trusted.equals(installer))
                return true;
        return false;
    }

    private static int getUid(Context context, String pkg) {
        try {
            return context.getPackageManager().getApplicationInfo(pkg, 0).uid;
        } catch (Throwable ex) {
            return -1;
        }
    }

    public static long getDayStart(long now) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(now);
        calendar.set(Calendar.HOUR_OF_DAY, 0);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        return calendar.getTimeInMillis();
    }
}
