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

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import androidx.preference.PreferenceManager;

/**
 * Reboot-safe watchdog. JobScheduler keeps this job across reboots, so a killed
 * or suspended VPN service is started again without waiting for the app to be
 * opened. The job does nothing when the firewall is disabled by the user.
 */
public class ServiceWatchdog extends JobService {
    private static final String TAG = "NetGuard.Watchdog";

    @Override
    public boolean onStartJob(JobParameters params) {
        Context context = this;
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            boolean enabled = prefs.getBoolean("enabled", false);
            if (enabled && Keepalive.isEnabled(context) && !ServiceSinkhole.isRunning()) {
                Log.i(TAG, "Service is not running, restarting");
                ServiceSinkhole.start("watchdog job", context);
            } else
                Log.i(TAG, "Watchdog checked running=" + ServiceSinkhole.isRunning() +
                        " enabled=" + enabled);
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }

        jobFinished(params, false);
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        // Reschedule when the job was interrupted
        return true;
    }
}
