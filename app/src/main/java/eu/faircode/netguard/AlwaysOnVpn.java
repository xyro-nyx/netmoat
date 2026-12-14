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

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.UserManager;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;

import androidx.preference.PreferenceManager;

/**
 * Always-On VPN and lockdown ("Block connections without VPN") compatibility.
 *
 * Android does not allow a VPN app to exclude packages while lockdown mode is
 * active: addDisallowedApplication() throws IllegalArgumentException. The
 * firewall therefore switches to a full tunnel:
 *
 *   tun0: 0.0.0.0/0 and ::/0
 *
 * Every UID enters tun0 and is allowed or blocked by the native packet filter
 * (the UID comes from ConnectivityManager.getConnectionOwnerUid()). While
 * lockdown is active no allowed/disallowed application lists are set at all.
 *
 * The device protected snapshot only contains what is needed before the first
 * unlock (whether protection was on). Rules, DNS and plans live in the normal
 * credential protected preferences and are read right after USER_UNLOCKED.
 */
public class AlwaysOnVpn {
    private static final String TAG = "NetGuard.AlwaysOn";

    // Public, readable secure settings. Same keys Android uses for its own UI.
    private static final String SECURE_ALWAYS_ON_APP = "always_on_vpn_app";
    private static final String SECURE_ALWAYS_ON_LOCKDOWN = "always_on_vpn_lockdown";

    // Device protected snapshot (available before the first unlock on API 24+)
    private static final String DEVICE_PREFS = "boot_state";
    private static final String DEVICE_ENABLED = "enabled";
    private static final String DEVICE_FILTER = "filter";
    private static final String DEVICE_DNS = "dns";
    private static final String DEVICE_DNS2 = "dns2";
    private static final String DEVICE_BOOT_PENDING = "boot_pending";
    private static final String DEVICE_BOOT_AT = "boot_at";

    /** True after the first unlock (always true before Android 7). */
    public static boolean isUserUnlocked(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N)
            return true;
        try {
            UserManager um = (UserManager) context.getSystemService(Context.USER_SERVICE);
            return (um == null || um.isUserUnlocked());
        } catch (Throwable ex) {
            return false;
        }
    }

    public static String getAlwaysOnPackage(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N)
            return null;
        try {
            return Settings.Secure.getString(
                    context.getContentResolver(), SECURE_ALWAYS_ON_APP);
        } catch (Throwable ex) {
            Log.w(TAG, "Always-on package " + ex);
            return null;
        }
    }

    public static boolean isAlwaysOn(Context context) {
        String pkg = getAlwaysOnPackage(context);
        return (!TextUtils.isEmpty(pkg) && pkg.equals(context.getPackageName()));
    }

    public static boolean isAnotherAlwaysOn(Context context) {
        String pkg = getAlwaysOnPackage(context);
        return (!TextUtils.isEmpty(pkg) && !pkg.equals(context.getPackageName()));
    }

    /**
     * VpnService.isLockdownEnabled() is an instance method, so it is used by
     * ServiceSinkhole itself. Other components read the secure setting, which
     * is the same value the system UI writes.
     */
    public static boolean isLockdown(Context context) {
        try {
            return (Settings.Secure.getInt(
                    context.getContentResolver(), SECURE_ALWAYS_ON_LOCKDOWN, 0) != 0);
        } catch (Throwable ex) {
            Log.w(TAG, "Lockdown state " + ex);
            return false;
        }
    }

    public static Intent getSettingsIntent() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            return new Intent(Settings.ACTION_VPN_SETTINGS);
        return new Intent(Settings.ACTION_WIRELESS_SETTINGS);
    }

    /**
     * Called before every start/reload.
     *
     * Lockdown can only work when packets can be inspected internally. If the
     * native filter is available, filtering is switched on so the full tunnel
     * is filtered by UID. If not, false is returned and the caller shows the
     * actionable "turn lockdown off" prompt instead of silently breaking the
     * connection.
     */
    public static boolean canRunLockdown(Context context) {
        return Util.canFilter(context);
    }

    public static boolean apply(Context context, SharedPreferences prefs, boolean lockdown) {
        if (!lockdown)
            return false;

        boolean filter = prefs.getBoolean("filter", false);
        if (!filter && canRunLockdown(context)) {
            Log.i(TAG, "Lockdown active: enabling internal packet filtering");
            prefs.edit().putBoolean("filter", true).apply();
            filter = true;
        }

        if (!filter)
            Log.w(TAG, "Lockdown active without a usable packet filter");
        return filter;
    }

    /**
     * True when lockdown is on but this build cannot filter packets internally.
     * Only then the user has to turn "Block connections without VPN" off.
     */
    public static boolean needsLockdownPrompt(Context context) {
        return (isLockdown(context) && !canRunLockdown(context));
    }

    // ---- Device protected boot state ----

    private static SharedPreferences getDevicePrefs(Context context) {
        try {
            Context device = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
                    ? context.createDeviceProtectedStorageContext()
                    : context);
            return device.getSharedPreferences(DEVICE_PREFS, Context.MODE_PRIVATE);
        } catch (Throwable ex) {
            Log.w(TAG, "Device protected storage " + ex);
            return context.getSharedPreferences(DEVICE_PREFS, Context.MODE_PRIVATE);
        }
    }

    /** Stores the minimum needed to decide about starting before the unlock. */
    public static void saveState(Context context) {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            getDevicePrefs(context).edit()
                    .putBoolean(DEVICE_ENABLED, prefs.getBoolean("enabled", false))
                    .putBoolean(DEVICE_FILTER, prefs.getBoolean("filter", false))
                    .putString(DEVICE_DNS, prefs.getString("dns", null))
                    .putString(DEVICE_DNS2, prefs.getString("dns2", null))
                    .apply();
        } catch (Throwable ex) {
            Log.w(TAG, "Save boot state " + ex);
        }
    }

    public static boolean isEnabledInDeviceStorage(Context context) {
        try {
            return getDevicePrefs(context).getBoolean(DEVICE_ENABLED, false);
        } catch (Throwable ex) {
            return false;
        }
    }

    /**
     * Last active configuration, re-applied when the credential protected
     * preferences are missing after a reinstall/restore. Never overwrites a
     * value that already exists.
     */
    public static void restoreState(Context context) {
        try {
            SharedPreferences device = getDevicePrefs(context);
            if (!device.contains(DEVICE_ENABLED))
                return;

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            SharedPreferences.Editor editor = prefs.edit();
            boolean changed = false;

            if (!prefs.contains("enabled")) {
                editor.putBoolean("enabled", device.getBoolean(DEVICE_ENABLED, false));
                changed = true;
            }
            if (!prefs.contains("filter")) {
                editor.putBoolean("filter", device.getBoolean(DEVICE_FILTER, false));
                changed = true;
            }
            for (String key : new String[]{"dns", "dns2"}) {
                String value = device.getString(key, null);
                if (!prefs.contains(key) && !TextUtils.isEmpty(value)) {
                    editor.putString(key, value);
                    changed = true;
                }
            }

            if (changed)
                editor.apply();
        } catch (Throwable ex) {
            Log.w(TAG, "Restore boot state " + ex);
        }
    }

    public static void markBootPending(Context context) {
        try {
            getDevicePrefs(context).edit()
                    .putBoolean(DEVICE_BOOT_PENDING, true)
                    .putLong(DEVICE_BOOT_AT, System.currentTimeMillis())
                    .apply();
        } catch (Throwable ex) {
            Log.w(TAG, "Mark boot pending " + ex);
        }
    }

    public static boolean isBootPending(Context context) {
        try {
            return getDevicePrefs(context).getBoolean(DEVICE_BOOT_PENDING, false);
        } catch (Throwable ex) {
            return false;
        }
    }

    public static void clearBootPending(Context context) {
        try {
            getDevicePrefs(context).edit()
                    .remove(DEVICE_BOOT_PENDING)
                    .remove(DEVICE_BOOT_AT)
                    .apply();
        } catch (Throwable ex) {
            Log.w(TAG, "Clear boot pending " + ex);
        }
    }

    public static String describe(Context context) {
        String state;
        if (isAlwaysOn(context))
            state = context.getString(R.string.ao_enabled);
        else if (isAnotherAlwaysOn(context))
            state = context.getString(R.string.ao_other);
        else
            state = context.getString(R.string.ao_disabled);

        return context.getString(R.string.ao_summary, state,
                context.getString(isLockdown(context) ? R.string.ao_on : R.string.ao_off));
    }
}
