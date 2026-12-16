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

import android.annotation.TargetApi;
import android.app.Activity;
import android.app.Application;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.FrameLayout;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.graphics.Insets;
import androidx.core.view.OnApplyWindowInsetsListener;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import androidx.preference.PreferenceManager;

public class ApplicationEx extends Application {
    private static final String TAG = "NetGuard.App";

    private Thread.UncaughtExceptionHandler mPrevHandler;

    @Override
    public void onCreate() {
        super.onCreate();
        Log.i(TAG, "Create version=" + Util.getSelfVersionName(this) + "/" + Util.getSelfVersionCode(this));

        // Credential encrypted preferences are unavailable before the first
        // unlock (boot receiver / Direct Boot), so theme setup waits for unlock.
        if (Util.isUserUnlocked(this)) {
            // Apply Theme mode (System/Light/Dark) before any activity is created
            Util.applyNightMode(this);

            // Theme safety guard: if the process dies before the UI has been up
            // for 3 seconds, the crash handler resets the theme (see below), so a
            // broken theme value can never brick the app on every launch
            final SharedPreferences guardPrefs = PreferenceManager.getDefaultSharedPreferences(this);
            guardPrefs.edit().putBoolean("theme_guard", true).apply();
            new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(new Runnable() {
                @Override
                public void run() {
                    guardPrefs.edit().putBoolean("theme_guard", false).apply();
                }
            }, 3000);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            createNotificationChannels();

        // Reboot-safe watchdog job (does nothing when protection is off).
        // Before the first unlock the credential protected preferences are not
        // available yet; the boot receiver only records the boot in device
        // protected storage and the watchdog is scheduled after unlock.
        if (Util.isUserUnlocked(this))
            Keepalive.ensure(this);

        mPrevHandler = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread thread, Throwable ex) {
                // Reset the theme when the UI never became stable (launch
                // crash or crash right after a theme change) and leave the
                // stack trace in Downloads for diagnosis
                try {
                    SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ApplicationEx.this);
                    if (prefs.getBoolean("theme_guard", false)) {
                        Log.w(TAG, "Launch crash, resetting theme: " + ex);
                        prefs.edit().putString("theme", "teal").putBoolean("theme_guard", false).commit();
                    }
                    dumpCrash(ex);
                } catch (Throwable ignored) {
                    Log.w(TAG, "Crash handling failed " + ignored);
                }

                if (Util.ownFault(ApplicationEx.this, ex)
                        && Util.isPlayStoreInstall(ApplicationEx.this)) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    mPrevHandler.uncaughtException(thread, ex);
                } else {
                    Log.w(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    System.exit(1);
                }
            }
        });

        registerActivityLifecycleCallbacks(new ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(@NonNull Activity activity, @Nullable Bundle savedInstanceState) {
                TypedValue tv = new TypedValue();
                activity.getTheme().resolveAttribute(R.attr.colorPrimaryDark, tv, true);
                int colorPrimaryDark = tv.data;

                Window window = activity.getWindow();
                ViewGroup decor = (ViewGroup) window.getDecorView();

                //WindowCompat.setDecorFitsSystemWindows(window, false);

                decor.setBackgroundColor(colorPrimaryDark);

                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM)
                    window.setStatusBarColor(colorPrimaryDark);

                View statusBarBackground = new View(activity);
                statusBarBackground.setBackgroundColor(colorPrimaryDark);
                statusBarBackground.setClickable(false);
                statusBarBackground.setFocusable(false);
                statusBarBackground.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);

                FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0);
                params.gravity = Gravity.TOP;

                decor.addView(statusBarBackground, params);

                ViewCompat.setOnApplyWindowInsetsListener(statusBarBackground, new OnApplyWindowInsetsListener() {
                    @NonNull
                    @Override
                    public WindowInsetsCompat onApplyWindowInsets(@NonNull View v, @NonNull WindowInsetsCompat insets) {
                        Insets bars = insets.getInsets(WindowInsetsCompat.Type.statusBars() | WindowInsetsCompat.Type.displayCutout());
                        ViewGroup.LayoutParams lparams = v.getLayoutParams();
                        if (lparams.height != bars.top) {
                            lparams.height = bars.top;
                            v.setLayoutParams(lparams);
                        }
                        return insets;
                    }
                });

                ViewCompat.requestApplyInsets(statusBarBackground);

                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(activity);
                String mode = prefs.getString("theme_mode", prefs.getBoolean("dark_theme", false) ? "dark" : "light");
                boolean dark;
                if ("dark".equals(mode)) dark = true;
                else if ("light".equals(mode)) dark = false;
                else dark = (activity.getResources().getConfiguration().uiMode
                        & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
                        == android.content.res.Configuration.UI_MODE_NIGHT_YES;
                String theme = prefs.getString("theme", "teal");
                boolean midnight = "midnight".equals(theme);

                View content = activity.findViewById(android.R.id.content);
                content.setBackgroundColor(midnight ? Color.BLACK : (dark ? Color.parseColor("#ff121212") : Color.WHITE));

                int initPadLeft = content.getPaddingLeft();
                int initPadTop = content.getPaddingTop();
                int initPadRight = content.getPaddingRight();
                int initPadBottom = content.getPaddingBottom();

                ViewCompat.setOnApplyWindowInsetsListener(content, new OnApplyWindowInsetsListener() {
                    @NonNull
                    @Override
                    public WindowInsetsCompat onApplyWindowInsets(@NonNull View v, @NonNull WindowInsetsCompat insets) {
                        Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
                        v.setPadding(initPadLeft + bars.left, initPadTop + bars.top, initPadRight + bars.right, initPadBottom + bars.bottom);
                        return insets;
                    }
                });
            }

            @Override
            public void onActivityStarted(@NonNull Activity activity) {
            }

            @Override
            public void onActivityResumed(@NonNull Activity activity) {
            }

            @Override
            public void onActivityPaused(@NonNull Activity activity) {
            }

            @Override
            public void onActivityStopped(@NonNull Activity activity) {
            }

            @Override
            public void onActivitySaveInstanceState(@NonNull Activity activity, @NonNull Bundle outState) {
            }

            @Override
            public void onActivityDestroyed(@NonNull Activity activity) {
            }
        });
    }

    @TargetApi(Build.VERSION_CODES.O)
    private void dumpCrash(Throwable ex) {
        try {
            String name = "netguard-crash-" + System.currentTimeMillis() + ".txt";
            String text = "Version " + Util.getSelfVersionName(this) + "/" + Util.getSelfVersionCode(this) +
                    "\n" + new java.util.Date() + "\n\n" + Log.getStackTraceString(ex);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                android.content.ContentValues values = new android.content.ContentValues();
                values.put(android.provider.MediaStore.Downloads.DISPLAY_NAME, name);
                values.put(android.provider.MediaStore.Downloads.MIME_TYPE, "text/plain");
                values.put(android.provider.MediaStore.Downloads.IS_PENDING, 1);
                android.net.Uri uri = getContentResolver().insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri != null) {
                    java.io.OutputStream os = getContentResolver().openOutputStream(uri);
                    if (os != null) {
                        os.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        os.close();
                        values.clear();
                        values.put(android.provider.MediaStore.Downloads.IS_PENDING, 0);
                        getContentResolver().update(uri, values, null, null);
                    }
                }
            } else {
                java.io.File dir = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS);
                java.io.FileWriter w = new java.io.FileWriter(new java.io.File(dir, name));
                w.write(text);
                w.close();
            }
            Log.w(TAG, "Crash dump written to Downloads/" + name);
        } catch (Throwable ex2) {
            Log.w(TAG, "Crash dump failed " + ex2);
        }
    }

    private void createNotificationChannels() {

        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);

        NotificationChannel foreground = new NotificationChannel("foreground", getString(R.string.channel_foreground), NotificationManager.IMPORTANCE_MIN);
        foreground.setSound(null, Notification.AUDIO_ATTRIBUTES_DEFAULT);
        nm.createNotificationChannel(foreground);

        NotificationChannel protection = new NotificationChannel("protection", getString(R.string.channel_protection), NotificationManager.IMPORTANCE_LOW);
        protection.setSound(null, Notification.AUDIO_ATTRIBUTES_DEFAULT);
        protection.setShowBadge(false);
        nm.createNotificationChannel(protection);

        NotificationChannel notify = new NotificationChannel("notify", getString(R.string.channel_notify), NotificationManager.IMPORTANCE_DEFAULT);
        notify.setSound(null, Notification.AUDIO_ATTRIBUTES_DEFAULT);
        notify.setBypassDnd(true);
        nm.createNotificationChannel(notify);

        NotificationChannel access = new NotificationChannel("access", getString(R.string.channel_access), NotificationManager.IMPORTANCE_DEFAULT);
        access.setSound(null, Notification.AUDIO_ATTRIBUTES_DEFAULT);
        access.setBypassDnd(true);
        nm.createNotificationChannel(access);

        NotificationChannel malware = new NotificationChannel("malware", getString(R.string.setting_malware), NotificationManager.IMPORTANCE_HIGH);
        malware.setSound(null, Notification.AUDIO_ATTRIBUTES_DEFAULT);
        malware.setBypassDnd(true);
        nm.createNotificationChannel(malware);
    }
}
