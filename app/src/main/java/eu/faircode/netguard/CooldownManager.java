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
    NetGuard modifications Copyright 2026 by NetGuard contributors
*/

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;
import android.util.Log;

import java.util.HashSet;
import java.util.Set;

/**
 * Thermal cooldown engine.
 * <p>
 * Reads the battery temperature, battery level, charging state and the SoC
 * thermal status to decide whether the phone needs to be cooled down. When it
 * does, ServiceSinkhole blocks the network of every app except the app on
 * screen (and apps the user marked to stay online) and closes background
 * apps, which is what actually brings the temperature down.
 * <p>
 * The decision is event driven and runs at most every two seconds on the
 * existing foreground poll thread, so it never sits in the packet path.
 * <p>
 * Modes (pref "cooldown_mode"):
 * off     - never engages
 * auto    - engages on temperature/thermal trigger (default)
 * manual  - engages immediately and stays engaged until the mode changes
 * <p>
 * Auto mode is snoozed for 30 minutes by the "Ignore" notification action
 * (pref "cooldown_snooze_until").
 */
public class CooldownManager {
    private static final String TAG = "NetGuard.Cooldown";

    public static final int NOTIFY_COOLDOWN = 15;

    /**
     * Battery temperature in degrees Celsius, or -1 when unavailable.
     * Read from the sticky battery broadcast, which every device reports.
     */
    public static float getBatteryTempC(Context context) {
        try {
            Intent intent = context.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (intent != null) {
                int tenths = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0);
                if (tenths > 0)
                    return tenths / 10f;
            }
        } catch (Throwable ex) {
            Log.w(TAG, "getBatteryTempC " + ex);
        }
        return -1;
    }

    /**
     * Battery level in percent, or -1 when unavailable.
     */
    public static int getBatteryLevel(Context context) {
        try {
            Intent intent = context.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (intent != null) {
                int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
                if (level >= 0 && scale > 0)
                    return Math.round(100f * level / scale);
            }
        } catch (Throwable ex) {
            Log.w(TAG, "getBatteryLevel " + ex);
        }
        return -1;
    }

    public static boolean isCharging(Context context) {
        try {
            Intent intent = context.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (intent != null) {
                int status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                return (status == BatteryManager.BATTERY_STATUS_CHARGING ||
                        status == BatteryManager.BATTERY_STATUS_FULL);
            }
        } catch (Throwable ex) {
            Log.w(TAG, "isCharging " + ex);
        }
        return false;
    }

    /**
     * SoC thermal status: 0 none, 1 light, 2 moderate, 3 severe,
     * 4 critical, 5 emergency, 6 shutdown. 0 when unsupported.
     */
    public static int getThermalStatus(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            try {
                PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
                if (pm != null)
                    return pm.getCurrentThermalStatus();
            } catch (Throwable ex) {
                Log.w(TAG, "getThermalStatus " + ex);
            }
        return 0;
    }

    /**
     * Close background apps so the phone can cool down. Only processes Android
     * considers safe to kill in the background are affected: the app on screen,
     * foreground services, the launcher, persistent processes, system shared
     * uids and everything in keepUids are never touched.
     */
    public static void killBackgroundApps(Context context, Set<Integer> keepUids) {
        try {
            ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
            PackageManager pm = context.getPackageManager();
            if (am == null || pm == null)
                return;

            Set<Integer> keep = new HashSet<>(keepUids);

            // Never close the launcher
            Intent home = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME);
            ResolveInfo ri = pm.resolveActivity(home, 0);
            if (ri != null && ri.activityInfo != null)
                keep.add(ri.activityInfo.applicationInfo.uid);

            int killed = 0;
            for (ApplicationInfo app : pm.getInstalledApplications(0)) {
                if (app.uid < 10000 || keep.contains(app.uid))
                    continue;
                if ((app.flags & ApplicationInfo.FLAG_PERSISTENT) != 0)
                    continue;
                am.killBackgroundProcesses(app.packageName);
                killed++;
            }
            Log.i(TAG, "Closed background apps=" + killed);
        } catch (Throwable ex) {
            Log.e(TAG, "killBackgroundApps " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }
}
