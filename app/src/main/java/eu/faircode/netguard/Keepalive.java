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

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.preference.PreferenceManager;

import java.lang.reflect.Method;
import java.util.Locale;

/**
 * Keeps the firewall alive on Android and on aggressive OEM builds (MIUI/HyperOS,
 * EMUI, ColorOS, Funtouch, One UI).
 *
 * The VPN service itself is an ongoing foreground service. This class adds the
 * non-visible parts: a bounded partial wake lock that is only held while traffic
 * is flowing, a reboot-safe JobScheduler watchdog and helpers for the battery
 * optimization / autostart screens. Nothing here keeps the CPU awake for no
 * reason; the wake lock expires by itself when no session is active.
 */
public class Keepalive {
    private static final String TAG = "NetGuard.Keepalive";

    public static final String PREF_KEEPALIVE = "keepalive";

    public static final int JOB_WATCHDOG = 7101;

    private static final String ACTION_RESTART = "eu.faircode.netguard.RESTART";
    private static final int REQUEST_RESTART = 2;

    private static final long WAKELOCK_TIMEOUT = 10 * 60 * 1000L;
    private static final long WAKELOCK_TICK = 4 * 60 * 1000L;

    private static PowerManager.WakeLock wakeLock = null;
    private static long wakeLockAt = 0;

    public static boolean isEnabled(Context context) {
        return PreferenceManager.getDefaultSharedPreferences(context)
                .getBoolean(PREF_KEEPALIVE, true);
    }

    // ---- Battery optimization / Doze ----

    public static boolean isIgnoringBatteryOptimizations(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
            return true;
        try {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            return (pm != null && pm.isIgnoringBatteryOptimizations(context.getPackageName()));
        } catch (Throwable ex) {
            Log.w(TAG, "Battery optimization state " + ex);
            return true;
        }
    }

    public static boolean isDeviceIdle(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
            return false;
        try {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            return (pm != null && pm.isDeviceIdleMode());
        } catch (Throwable ex) {
            return false;
        }
    }

    public static Intent getBatteryOptimizationIntent(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            try {
                Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                intent.setData(Uri.parse("package:" + context.getPackageName()));
                return intent;
            } catch (Throwable ignored) {
            }
        return new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
    }

    // ---- OEM autostart guidance ----

    private static final int NOTIFY_AUTOSTART = 7102;
    private static final String PREF_AUTOSTART_NOTIFIED = "oem_autostart_notified";

    public static boolean isMiui() {
        try {
            String manufacturer = Build.MANUFACTURER;
            if (manufacturer != null) {
                String m = manufacturer.toLowerCase(Locale.ROOT);
                if (m.contains("xiaomi") || m.contains("redmi") || m.contains("poco"))
                    return true;
            }
            // HyperOS/MIUI builds expose this system property
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class);
            Object value = get.invoke(null, "ro.miui.ui.version.name");
            return (value instanceof String && !TextUtils.isEmpty((String) value));
        } catch (Throwable ex) {
            return false;
        }
    }

    public static Intent getAutostartIntent(Context context) {
        try {
            Intent intent = new Intent();
            intent.setComponent(new ComponentName("com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity"));
            if (intent.resolveActivity(context.getPackageManager()) != null)
                return intent;
        } catch (Throwable ex) {
            Log.w(TAG, "MIUI autostart intent " + ex);
        }
        return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + context.getPackageName()));
    }

    /**
     * One notification per week on MIUI/HyperOS when the app is not battery
     * exempt. Tapping it opens the autostart screen directly; MIUI still needs
     * the user to flip the switch, there is no API for that.
     */
    public static void notifyAutostartIfNeeded(Context context) {
        try {
            if (!isMiui() || isIgnoringBatteryOptimizations(context) || !isEnabled(context))
                return;

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            long last = prefs.getLong(PREF_AUTOSTART_NOTIFIED, 0);
            if (System.currentTimeMillis() - last < 7 * 24 * 3600 * 1000L)
                return;
            prefs.edit().putLong(PREF_AUTOSTART_NOTIFIED, System.currentTimeMillis()).apply();

            Intent intent = getAutostartIntent(context);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    context, NOTIFY_AUTOSTART, intent, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(context, "protection")
                    .setSmallIcon(R.drawable.ic_error_white_24dp)
                    .setContentTitle(context.getString(R.string.ao_miui_title))
                    .setContentText(context.getString(R.string.ao_miui_text))
                    .setContentIntent(pi)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                    .setAutoCancel(true);

            NotificationCompat.BigTextStyle style = new NotificationCompat.BigTextStyle(builder);
            style.bigText(context.getString(R.string.ao_miui_text));

            if (Util.canNotify(context))
                NotificationManagerCompat.from(context).notify(NOTIFY_AUTOSTART, style.build());
        } catch (Throwable ex) {
            Log.w(TAG, "Autostart notification " + ex);
        }
    }

    // ---- Bounded wake lock ----

    public static synchronized void acquire(Context context, long timeout) {
        try {
            if (timeout <= 0)
                return;
            if (wakeLock == null) {
                PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
                if (pm == null)
                    return;
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,
                        context.getString(R.string.app_name) + " keepalive");
                wakeLock.setReferenceCounted(false);
            }
            wakeLock.acquire(timeout);
            wakeLockAt = SystemClock.elapsedRealtime();
        } catch (Throwable ex) {
            Log.w(TAG, "Wake lock " + ex);
        }
    }

    public static synchronized void release() {
        try {
            if (wakeLock != null && wakeLock.isHeld())
                wakeLock.release();
        } catch (Throwable ex) {
            Log.w(TAG, "Wake lock release " + ex);
        } finally {
            wakeLockAt = 0;
        }
    }

    public static synchronized boolean isHeld() {
        try {
            return (wakeLock != null && wakeLock.isHeld());
        } catch (Throwable ex) {
            return false;
        }
    }

    /**
     * Called from the foreground monitor. Only holds the CPU while the VPN is
     * enforcing and there is at least one active session. The lock expires by
     * itself, so an idle phone goes back to sleep.
     */
    public static void tick(Context context, boolean active) {
        if (!isEnabled(context)) {
            if (isHeld())
                release();
            return;
        }
        if (!active)
            return;
        long now = SystemClock.elapsedRealtime();
        if (!isHeld() || now - wakeLockAt >= WAKELOCK_TICK)
            acquire(context, WAKELOCK_TIMEOUT);
    }

    // ---- Reboot-safe watchdog ----

    public static void apply(Context context) {
        if (isEnabled(context)) {
            scheduleWatchdog(context);
        } else {
            cancelWatchdog(context);
            cancelRestart(context);
            release();
        }
    }

    public static void scheduleWatchdog(Context context) {
        try {
            JobScheduler js = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js == null)
                return;
            JobInfo job = new JobInfo.Builder(JOB_WATCHDOG,
                    new ComponentName(context, ServiceWatchdog.class))
                    .setPersisted(true)
                    .setPeriodic(15 * 60 * 1000L)
                    .build();
            js.schedule(job);
            Log.i(TAG, "Watchdog job scheduled");
        } catch (Throwable ex) {
            Log.w(TAG, "Watchdog job " + ex);
        }
    }

    public static void cancelWatchdog(Context context) {
        try {
            JobScheduler js = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js != null)
                js.cancel(JOB_WATCHDOG);
        } catch (Throwable ex) {
            Log.w(TAG, "Cancel watchdog " + ex);
        }
    }

    public static boolean isWatchdogScheduled(Context context) {
        try {
            JobScheduler js = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js == null)
                return false;
            for (JobInfo job : js.getAllPendingJobs())
                if (job.getId() == JOB_WATCHDOG)
                    return true;
        } catch (Throwable ex) {
            Log.w(TAG, "Watchdog state " + ex);
        }
        return false;
    }

    /** Fast restart after a swipe-away or a low-memory kill. */
    public static void scheduleRestart(Context context, long delay) {
        try {
            Intent intent = new Intent(context, ServiceSinkhole.class);
            intent.setAction(ACTION_RESTART);
            PendingIntent pi;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                pi = PendingIntentCompat.getForegroundService(
                        context, REQUEST_RESTART, intent, PendingIntent.FLAG_UPDATE_CURRENT);
            else
                pi = PendingIntentCompat.getService(
                        context, REQUEST_RESTART, intent, PendingIntent.FLAG_UPDATE_CURRENT);

            AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            if (am == null)
                return;
            long at = SystemClock.elapsedRealtime() + Math.max(0, delay);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME, at, pi);
            else
                am.set(AlarmManager.ELAPSED_REALTIME, at, pi);
            Log.i(TAG, "Restart scheduled in " + delay + " ms");
        } catch (Throwable ex) {
            Log.w(TAG, "Restart schedule " + ex);
        }
    }

    public static void cancelRestart(Context context) {
        try {
            Intent intent = new Intent(context, ServiceSinkhole.class);
            intent.setAction(ACTION_RESTART);
            PendingIntent pi;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                pi = PendingIntentCompat.getForegroundService(
                        context, REQUEST_RESTART, intent, PendingIntent.FLAG_NO_CREATE);
            else
                pi = PendingIntentCompat.getService(
                        context, REQUEST_RESTART, intent, PendingIntent.FLAG_NO_CREATE);
            if (pi != null) {
                AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
                if (am != null)
                    am.cancel(pi);
                pi.cancel();
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Cancel restart " + ex);
        }
    }

    /** Makes sure the watchdog alarm is running when the user enabled the firewall. */
    public static void ensure(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        if (!prefs.getBoolean("enabled", false)) {
            cancelWatchdog(context);
            return;
        }
        apply(context);
    }
}
