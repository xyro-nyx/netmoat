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

import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.util.Calendar;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Mobile data plan management: daily, weekly and monthly limits with
 * warnings and optional automatic blocking. Usage comes from the system
 * per-UID network statistics, so it matches what the operator counts.
 */
public class DataPlan {
    private static final String TAG = "NetGuard.Plan";

    public static final int LEVEL_OK = 0;
    public static final int LEVEL_WARN = 1;
    public static final int LEVEL_LIMIT = 2;

    public static final String PREF_ENABLED = "plan_enabled";
    public static final String PREF_DAILY = "plan_daily";
    public static final String PREF_WEEKLY = "plan_weekly";
    public static final String PREF_MONTHLY = "plan_monthly";
    public static final String PREF_CYCLE_DAY = "plan_cycle_day";
    public static final String PREF_WARN = "plan_warn";
    public static final String PREF_GRACE = "plan_grace";
    public static final String PREF_ACTION = "plan_action";
    public static final String PREF_NOTIFIED = "plan_notified";

    private static final long MB = 1024 * 1024;

    public static class Status {
        public boolean enabled = false;
        public boolean access = false;
        public int level = LEVEL_OK;
        public String action = "background";

        public long dayStart = 0;
        public long weekStart = 0;
        public long monthStart = 0;
        public long now = 0;

        public long dayUsed = 0, dayLimit = 0;
        public long weekUsed = 0, weekLimit = 0;
        public long monthUsed = 0, monthLimit = 0;

        /** Period that triggered the current level: day, week or month. */
        public String period = null;
        public long used = 0, limit = 0;
        public String text = null;

        public Map<Integer, Long> todayByUid = new HashMap<>();

        public boolean configured() {
            return enabled && (dayLimit > 0 || weekLimit > 0 || monthLimit > 0);
        }

        public boolean blocking() {
            return level == LEVEL_LIMIT && !"notify".equals(action);
        }

        public long triggerUsed() {
            if (dayLimit > 0 && "day".equals(period))
                return dayUsed;
            if (weekLimit > 0 && "week".equals(period))
                return weekUsed;
            if (monthLimit > 0 && "month".equals(period))
                return monthUsed;
            return used;
        }
    }

    public static Status getStatus(Context context) {
        Status status = new Status();

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        status.enabled = prefs.getBoolean(PREF_ENABLED, false);
        status.action = prefs.getString(PREF_ACTION, "background");

        int warn = parseInt(prefs.getString(PREF_WARN, "80"), 80);
        warn = Math.max(1, Math.min(100, warn));
        long grace = toBytes(parseInt(prefs.getString(PREF_GRACE, "0"), 0));

        status.dayLimit = toBytes(parseInt(prefs.getString(PREF_DAILY, "0"), 0));
        status.weekLimit = toBytes(parseInt(prefs.getString(PREF_WEEKLY, "0"), 0));
        status.monthLimit = toBytes(parseInt(prefs.getString(PREF_MONTHLY, "0"), 0));

        if (!status.configured())
            return status;

        status.access = Util.hasUsageAccess(context);
        if (!status.access)
            return status;

        NetworkStatsManager nsm = (NetworkStatsManager) context.getSystemService(Context.NETWORK_STATS_SERVICE);
        if (nsm == null)
            return status;

        long now = System.currentTimeMillis();
        status.now = now;
        status.dayStart = getDayStart(now);
        status.weekStart = getWeekStart(now);
        int cycle = parseInt(prefs.getString(PREF_CYCLE_DAY, "1"), 1);
        status.monthStart = getMonthStart(now, cycle);

        String subscriber = getSubscriberId(context);

        status.dayUsed = queryMobile(nsm, subscriber, status.dayStart, now, status.todayByUid);
        status.weekUsed = queryMobile(nsm, subscriber, status.weekStart, now, null);
        status.monthUsed = queryMobile(nsm, subscriber, status.monthStart, now, null);

        evaluate(status, warn, grace);
        return status;
    }

    private static void evaluate(Status status, int warn, long grace) {
        double bestRatio = -1;
        int level = LEVEL_OK;
        String period = null;
        long used = 0, limit = 0;

        String[] periods = {"day", "week", "month"};
        long[] useds = {status.dayUsed, status.weekUsed, status.monthUsed};
        long[] limits = {status.dayLimit, status.weekLimit, status.monthLimit};

        for (int i = 0; i < periods.length; i++) {
            if (limits[i] <= 0)
                continue;

            double ratio = (double) useds[i] / limits[i];
            int lvl;
            if (useds[i] >= limits[i] + grace)
                lvl = LEVEL_LIMIT;
            else if (ratio * 100 >= warn)
                lvl = LEVEL_WARN;
            else
                lvl = LEVEL_OK;

            if (lvl > level || (lvl == level && ratio > bestRatio)) {
                level = lvl;
                bestRatio = ratio;
                period = periods[i];
                used = useds[i];
                limit = limits[i];
            }
        }

        status.level = level;
        status.period = period;
        status.used = used;
        status.limit = limit;

        if (level > LEVEL_OK && limit > 0) {
            int percent = (int) (100L * used / limit);
            status.text = String.format(Locale.getDefault(), "%s of %s %s (%d%%)",
                    formatBytes(used),
                    formatBytes(limit),
                    periodName(status.period),
                    percent);
        }
    }

    public static String periodName(String period) {
        if ("day".equals(period))
            return "today";
        if ("week".equals(period))
            return "this week";
        if ("month".equals(period))
            return "this month";
        return "";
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

    public static long getWeekStart(long now) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(now);
        calendar.set(Calendar.HOUR_OF_DAY, 0);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        // Monday
        int dow = calendar.get(Calendar.DAY_OF_WEEK);
        int days = (dow == Calendar.SUNDAY ? 6 : dow - Calendar.MONDAY);
        calendar.add(Calendar.DAY_OF_MONTH, -days);
        return calendar.getTimeInMillis();
    }

    public static long getMonthStart(long now, int cycleDay) {
        cycleDay = Math.max(1, Math.min(28, cycleDay));
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(now);
        setDayOfMonth(calendar, cycleDay);
        if (calendar.getTimeInMillis() > now) {
            calendar.add(Calendar.MONTH, -1);
            setDayOfMonth(calendar, cycleDay);
        }
        return calendar.getTimeInMillis();
    }

    private static void setDayOfMonth(Calendar calendar, int day) {
        calendar.set(Calendar.DAY_OF_MONTH, 1);
        int max = calendar.getActualMaximum(Calendar.DAY_OF_MONTH);
        calendar.set(Calendar.DAY_OF_MONTH, Math.min(day, max));
        calendar.set(Calendar.HOUR_OF_DAY, 0);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
    }

    public static long queryMobile(NetworkStatsManager nsm, String subscriber,
                                   long start, long end, Map<Integer, Long> byUid) {
        NetworkStats stats = null;
        try {
            stats = nsm.querySummary(ConnectivityManager.TYPE_MOBILE, subscriber, start, end);
        } catch (Throwable ex) {
            if (subscriber != null) {
                try {
                    stats = nsm.querySummary(ConnectivityManager.TYPE_MOBILE, null, start, end);
                } catch (Throwable ex2) {
                    Log.w(TAG, "Mobile query failed: " + ex2);
                }
            } else
                Log.w(TAG, "Mobile query failed: " + ex);
        }

        if (stats == null)
            return 0;

        long total = 0;
        try {
            NetworkStats.Bucket bucket = new NetworkStats.Bucket();
            while (stats.hasNextBucket()) {
                if (!stats.getNextBucket(bucket))
                    break;
                int uid = bucket.getUid();
                long bytes = bucket.getRxBytes() + bucket.getTxBytes();
                if (bytes <= 0)
                    continue;
                total += bytes;
                if (byUid != null && uid >= 0) {
                    Long old = byUid.get(uid);
                    byUid.put(uid, (old == null ? 0 : old) + bytes);
                }
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Mobile buckets failed: " + ex);
        } finally {
            try {
                stats.close();
            } catch (Throwable ignored) {
            }
        }
        return total;
    }

    public static void queryMobileSplit(NetworkStatsManager nsm, String subscriber,
                                        long start, long end, Map<Integer, long[]> byUid) {
        NetworkStats stats = null;
        try {
            stats = nsm.querySummary(ConnectivityManager.TYPE_MOBILE, subscriber, start, end);
        } catch (Throwable ex) {
            if (subscriber != null) {
                try {
                    stats = nsm.querySummary(ConnectivityManager.TYPE_MOBILE, null, start, end);
                } catch (Throwable ex2) {
                    Log.w(TAG, "Mobile split query failed: " + ex2);
                }
            } else
                Log.w(TAG, "Mobile split query failed: " + ex);
        }

        if (stats == null)
            return;

        try {
            NetworkStats.Bucket bucket = new NetworkStats.Bucket();
            while (stats.hasNextBucket()) {
                if (!stats.getNextBucket(bucket))
                    break;
                int uid = bucket.getUid();
                if (uid < 0)
                    continue;
                long[] value = byUid.get(uid);
                if (value == null) {
                    value = new long[2];
                    byUid.put(uid, value);
                }
                value[0] += bucket.getRxBytes();
                value[1] += bucket.getTxBytes();
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Mobile split buckets failed: " + ex);
        } finally {
            try {
                stats.close();
            } catch (Throwable ignored) {
            }
        }
    }

    public static String getSubscriberId(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            return null;
        try {
            TelephonyManager tm = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);
            return (tm == null ? null : tm.getSubscriberId());
        } catch (Throwable ex) {
            return null;
        }
    }

    private static int parseInt(String value, int fallback) {
        try {
            return (value == null ? fallback : Integer.parseInt(value.trim()));
        } catch (Throwable ex) {
            return fallback;
        }
    }

    private static long toBytes(int megabytes) {
        if (megabytes <= 0)
            return 0;
        return (long) megabytes * MB;
    }

    public static String formatBytes(long bytes) {
        if (bytes < 0)
            bytes = 0;
        if (bytes < 1024)
            return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024)
            return String.format(Locale.getDefault(), "%.0f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024)
            return String.format(Locale.getDefault(), (mb < 10 ? "%.1f MB" : "%.0f MB"), mb);
        double gb = mb / 1024.0;
        return String.format(Locale.getDefault(), (gb < 10 ? "%.2f GB" : "%.1f GB"), gb);
    }
}
