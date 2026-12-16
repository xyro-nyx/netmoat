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

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.util.Log;
import android.widget.Toast;

/**
 * Handles the Block/Allow actions on unusual data use notifications.
 */
public class ActionReceiver extends BroadcastReceiver {
    private static final String TAG = "NetGuard.Action";

    public static final String ACTION_BLOCK = "eu.faircode.netguard.ACTION_BLOCK";
    public static final String ACTION_ALLOW = "eu.faircode.netguard.ACTION_ALLOW";
    public static final String ACTION_PANIC = "eu.faircode.netguard.ACTION_PANIC";
    public static final String ACTION_COOLDOWN_SNOOZE = "eu.faircode.netguard.ACTION_COOLDOWN_SNOOZE";
    public static final String ACTION_COOLDOWN_OFF = "eu.faircode.netguard.ACTION_COOLDOWN_OFF";

    public static final String EXTRA_PACKAGE = "package";

    @Override
    public void onReceive(Context context, Intent intent) {
        try {
            String action = (intent == null ? null : intent.getAction());
            if (action == null)
                return;

            Log.i(TAG, "Received " + action);

            if (ACTION_PANIC.equals(action)) {
                SharedPreferences prefs =
                        androidx.preference.PreferenceManager.getDefaultSharedPreferences(context);
                boolean panic = !prefs.getBoolean("panic", false);
                prefs.edit().putBoolean("panic", panic).apply();
                ServiceSinkhole.reload("panic", context, false);
                Toast.makeText(context,
                        context.getString(panic ? R.string.msg_panic_on : R.string.msg_panic_off),
                        Toast.LENGTH_LONG).show();
                return;
            }

            if (ACTION_COOLDOWN_SNOOZE.equals(action)) {
                androidx.preference.PreferenceManager.getDefaultSharedPreferences(context).edit()
                        .putLong("cooldown_snooze_until", System.currentTimeMillis() + 30 * 60 * 1000L)
                        .apply();
                Toast.makeText(context, R.string.msg_cooldown_snoozed, Toast.LENGTH_LONG).show();
                return;
            }

            if (ACTION_COOLDOWN_OFF.equals(action)) {
                androidx.preference.PreferenceManager.getDefaultSharedPreferences(context).edit()
                        .putString("cooldown_mode", "off")
                        .apply();
                Toast.makeText(context, R.string.msg_cooldown_off, Toast.LENGTH_LONG).show();
                return;
            }

            String pkg = (intent.getStringExtra(EXTRA_PACKAGE));
            if (pkg == null)
                return;

            boolean blocked = ACTION_BLOCK.equals(action);
            SharedPreferences other = context.getSharedPreferences("other", Context.MODE_PRIVATE);
            other.edit().putBoolean(pkg, blocked).apply();
            ServiceSinkhole.reload("notification action", context, false);
            androidx.localbroadcastmanager.content.LocalBroadcastManager.getInstance(context)
                    .sendBroadcast(new Intent(ActivityMain.ACTION_RULES_CHANGED));

            Toast.makeText(context,
                    context.getString(blocked ? R.string.msg_alert_blocked : R.string.msg_alert_allowed, pkg),
                    Toast.LENGTH_SHORT).show();
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
    }
}
