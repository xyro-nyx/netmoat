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
import android.util.Log;

import androidx.core.app.NotificationManagerCompat;

public class ReceiverPackageRemoved extends BroadcastReceiver {
    private static final String TAG = "NetGuard.Receiver";

    @Override
    public void onReceive(final Context context, Intent intent) {
        Log.i(TAG, "Received " + intent);
        Util.logExtras(intent);

        String action = (intent == null ? null : intent.getAction());
        if (Intent.ACTION_PACKAGE_FULLY_REMOVED.equals(action)) {
            int uid = intent.getIntExtra(Intent.EXTRA_UID, 0);
            if (uid > 0) {
                DatabaseHelper dh = DatabaseHelper.getInstance(context);
                dh.clearLog(uid);
                dh.clearAccess(uid, false);

                NotificationManagerCompat.from(context).cancel(uid); // installed notification
                NotificationManagerCompat.from(context).cancel(uid + 10000); // access notification
            }
        } else if (Intent.ACTION_PACKAGE_ADDED.equals(action)) {
            boolean replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
            if (replacing) return;
            int uid = intent.getIntExtra(Intent.EXTRA_UID, 0);
            String pkg = intent.getData() == null ? null : intent.getData().getSchemeSpecificPart();
            Log.i(TAG, "New app installed uid=" + uid + " pkg=" + pkg);
            try {
                android.content.SharedPreferences prefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(context);
                if (!prefs.getBoolean("enabled", false)) return;
                // notify user so they can review rules; default is block-new if configured
                String label = pkg;
                try {
                    android.content.pm.PackageManager pm = context.getPackageManager();
                    android.content.pm.ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    label = pm.getApplicationLabel(ai).toString();
                } catch (Throwable ignored) {}
                android.app.NotificationManager nm = (android.app.NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
                if (nm == null) return;
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                    android.app.NotificationChannel ch = new android.app.NotificationChannel("new_app", "New apps", android.app.NotificationManager.IMPORTANCE_DEFAULT);
                    nm.createNotificationChannel(ch);
                }
                android.content.Intent main = new android.content.Intent(context, ActivityMain.class);
                main.putExtra(ActivityMain.EXTRA_SEARCH, label);
                main.setFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK | android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP);
                android.app.PendingIntent pi = android.app.PendingIntent.getActivity(context, uid, main,
                        android.app.PendingIntent.FLAG_UPDATE_CURRENT | (android.os.Build.VERSION.SDK_INT >= 23 ? android.app.PendingIntent.FLAG_IMMUTABLE : 0));
                androidx.core.app.NotificationCompat.Builder b = new androidx.core.app.NotificationCompat.Builder(context, "new_app")
                        .setSmallIcon(R.drawable.ic_nm_shield_color)
                        .setContentTitle("New app installed")
                        .setContentText(label + " installed. Tap to review firewall rules.")
                        .setAutoCancel(true)
                        .setContentIntent(pi)
                        .setPriority(androidx.core.app.NotificationCompat.PRIORITY_DEFAULT);
                NotificationManagerCompat.from(context).notify(20000 + Math.abs(uid), b.build());
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString());
            }
        }
    }
}
