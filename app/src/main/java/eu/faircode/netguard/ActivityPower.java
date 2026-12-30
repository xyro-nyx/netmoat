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

import android.app.ActivityManager;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.AsyncTask;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Log;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;
import androidx.preference.PreferenceManager;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class ActivityPower extends AppCompatActivity {
    private static final String TAG = "NetGuard.Power";

    private static final long DAY = 24 * 3600 * 1000L;
    private static final long IDLE_AFTER = 60 * 60 * 1000L;

    private static final String[] BLOAT_KEYWORDS = {
            "miui.analytics", "miui.msa", "miui.daemon", "miui.joyose",
            "miui.bugreport", "miui.feedback", "miui.cloudservice",
            "miui.cloudbackup", "miui.miservice", "miui.systemad",
            "miui.hybrid", "mipicks", "xiaomi.discover", "xiaomi.analytics",
            "com.miui.cleanmaster", "com.miui.securityadd",
            "samsung.android.app.social", "com.sec.android.app.samsungapps",
            "com.huawei.appmarket", "com.hihonor.appmarket",
            "com.coloros.assistantscreen"
    };

    private LinearLayout content;
    private TextView tvMemory;
    private TextView tvBattery;
    private TextView tvDoze;
    private TextView tvWatchdog;
    private LinearLayout llIdle;

    private SharedPreferences prefs;
    private boolean loading = false;
    private boolean usageAsked = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_scroll);
        GlassHelper.apply(this);

        getSupportActionBar().setTitle(R.string.pm_title);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        content = findViewById(R.id.llContent);
        prefs = PreferenceManager.getDefaultSharedPreferences(this);

        build();
        loadIdle();
    }

    @Override
    public boolean onSupportNavigateUp() {
        finish();
        return true;
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateKeepaliveStatus();
        loadIdle();
    }

    private void build() {
        content.removeAllViews();

        addText(getString(R.string.keepalive_section), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);
        addSwitch(getString(R.string.keepalive_toggle),
                getString(R.string.keepalive_summary), Keepalive.PREF_KEEPALIVE, true);

        tvBattery = addStatusRow();
        tvBattery.setOnClickListener(v -> requestBattery());
        tvDoze = addStatusRow();
        tvWatchdog = addStatusRow();
        tvWatchdog.setOnClickListener(v -> {
            Keepalive.apply(this);
            updateKeepaliveStatus();
        });

        addText(getString(R.string.keepalive_note), true);
        addSpace();

        addSwitch(getString(R.string.pm_aggressive),
                getString(R.string.pm_aggressive_summary), "pm_enabled", false);
        addText(getString(R.string.pm_aggressive_note), true);
        addText(getString(R.string.pm_essential), true);

        tvMemory = addText("", true);

        addText(getString(R.string.pm_idle_title), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);

        llIdle = new LinearLayout(this);
        llIdle.setOrientation(LinearLayout.VERTICAL);
        content.addView(llIdle);

        android.widget.Button restrict = new android.widget.Button(this);
        restrict.setText(R.string.pm_block_idle);
        restrict.setOnClickListener(v -> restrictIdle());
        content.addView(restrict);

        android.widget.Button stop = new android.widget.Button(this);
        stop.setText(R.string.pm_force_stop);
        stop.setOnClickListener(v -> confirmForceStop());
        content.addView(stop);

        android.widget.Button bloat = new android.widget.Button(this);
        bloat.setText(R.string.pm_bloat);
        bloat.setOnClickListener(v -> showBloat());
        content.addView(bloat);
        addText(getString(R.string.pm_bloat_summary), true);

        android.widget.Button battery = new android.widget.Button(this);
        battery.setText(R.string.pm_battery_opt);
        battery.setOnClickListener(v -> requestBattery());
        content.addView(battery);
        addText(getString(R.string.pm_battery_summary), true);

        android.widget.Button autostart = new android.widget.Button(this);
        autostart.setText(R.string.pm_autostart);
        autostart.setOnClickListener(v -> openAutostart());
        content.addView(autostart);
        addText(getString(R.string.pm_autostart_summary), true);

        android.widget.Button refresh = new android.widget.Button(this);
        refresh.setText(R.string.pm_refresh);
        refresh.setOnClickListener(v -> loadIdle());
        content.addView(refresh);

        updateKeepaliveStatus();
    }

    private void updateKeepaliveStatus() {
        if (tvBattery == null)
            return;
        boolean exempt = Keepalive.isIgnoringBatteryOptimizations(this);
        tvBattery.setText(getString(R.string.keepalive_battery,
                getString(exempt ? R.string.keepalive_battery_exempt
                        : R.string.keepalive_battery_restricted)));
        tvDoze.setText(getString(R.string.keepalive_doze,
                getString(Keepalive.isDeviceIdle(this)
                        ? R.string.keepalive_doze_active : R.string.keepalive_doze_inactive)));
        tvWatchdog.setText(getString(R.string.keepalive_watchdog,
                getString(Keepalive.isWatchdogScheduled(this)
                        ? R.string.keepalive_watchdog_on : R.string.keepalive_watchdog_off)));
    }

    private TextView addStatusRow() {
        int pad = Math.round(8 * getResources().getDisplayMetrics().density);
        TextView view = new TextView(this);
        view.setTextAppearance(this, android.R.style.TextAppearance_Small);
        view.setPadding(0, pad, 0, pad);
        content.addView(view);
        return view;
    }

    private void addSpace() {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(12 * getResources().getDisplayMetrics().density)));
        content.addView(view);
    }

    private void addSwitch(String title, String summary, final String key, boolean def) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, Math.round(8 * getResources().getDisplayMetrics().density),
                0, Math.round(8 * getResources().getDisplayMetrics().density));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));

        TextView tvTitle = new TextView(this);
        tvTitle.setText(title);
        tvTitle.setTextAppearance(this, android.R.style.TextAppearance_Medium);

        TextView tvSummary = new TextView(this);
        tvSummary.setText(summary);
        tvSummary.setTextAppearance(this, android.R.style.TextAppearance_Small);
        tvSummary.setTextColor(getResources().getColor(R.color.colorGrayed));

        texts.addView(tvTitle);
        texts.addView(tvSummary);

        SwitchCompat toggle = new SwitchCompat(this);
        toggle.setChecked(prefs.getBoolean(key, def));
        toggle.setOnCheckedChangeListener((buttonView, isChecked) -> {
            prefs.edit().putBoolean(key, isChecked).apply();
            if (Keepalive.PREF_KEEPALIVE.equals(key)) {
                Keepalive.apply(ActivityPower.this);
                updateKeepaliveStatus();
            }
            ServiceSinkhole.reload("power manager", ActivityPower.this, false);
        });

        row.addView(texts);
        row.addView(toggle);
        content.addView(row);
    }

    private void loadIdle() {
        if (loading)
            return;

        // Without usage access UsageStats returns nothing: the whole screen
        // would silently show an empty list (off by default on MIUI)
        if (!Util.hasUsageAccess(this)) {
            llIdle.removeAllViews();
            addRowText(llIdle, getString(R.string.pm_usage_required));
            if (!usageAsked) {
                usageAsked = true;
                new AlertDialog.Builder(this)
                        .setTitle(R.string.pm_title)
                        .setMessage(R.string.pm_usage_required)
                        .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                            try {
                                startActivity(Util.getUsageAccessIntent(this));
                            } catch (Throwable ex) {
                                Toast.makeText(this, ex.toString(), Toast.LENGTH_LONG).show();
                            }
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            }
            return;
        }
        loading = true;

        new AsyncTask<Void, Void, List<AppUsage>>() {
            @Override
            protected List<AppUsage> doInBackground(Void... voids) {
                return getIdleApps(ActivityPower.this);
            }

            @Override
            protected void onPostExecute(List<AppUsage> apps) {
                loading = false;
                if (isFinishing() || isDestroyed())
                    return;

                llIdle.removeAllViews();
                tvMemory.setText(getMemory());

                if (apps.isEmpty()) {
                    addRowText(llIdle, getString(R.string.pm_idle_none));
                    return;
                }

                int limit = Math.min(100, apps.size());
                for (int i = 0; i < limit; i++) {
                    final AppUsage app = apps.get(i);
                    LinearLayout row = new LinearLayout(ActivityPower.this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    int pad = Math.round(8 * getResources().getDisplayMetrics().density);
                    row.setPadding(0, pad, 0, pad);
                    row.setBackgroundResource(android.R.drawable.list_selector_background);

                    ImageView icon = new ImageView(ActivityPower.this);
                    int size = Math.round(36 * getResources().getDisplayMetrics().density);
                    LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(size, size);
                    icon.setLayoutParams(ilp);
                    icon.setImageDrawable(app.icon);

                    LinearLayout texts = new LinearLayout(ActivityPower.this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(pad, 0, 0, 0);
                    texts.setLayoutParams(new LinearLayout.LayoutParams(
                            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));

                    TextView tvName = new TextView(ActivityPower.this);
                    tvName.setText(app.label);
                    tvName.setTextAppearance(ActivityPower.this,
                            android.R.style.TextAppearance_Medium);

                    TextView tvLast = new TextView(ActivityPower.this);
                    tvLast.setText(getString(R.string.pm_idle_line,
                            app.packageName, lastUsedText(app.lastUsed)));
                    tvLast.setTextAppearance(ActivityPower.this,
                            android.R.style.TextAppearance_Small);
                    tvLast.setTextColor(getResources().getColor(R.color.colorGrayed));

                    texts.addView(tvName);
                    texts.addView(tvLast);

                    row.addView(icon);
                    row.addView(texts);
                    row.setOnClickListener(v -> showApp(app));
                    llIdle.addView(row);
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private String getMemory() {
        try {
            ActivityManager am = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
            if (am != null) {
                am.getMemoryInfo(info);
                return getString(R.string.pm_ram,
                        DataPlan.formatBytes(info.availMem), DataPlan.formatBytes(info.totalMem));
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Memory " + ex);
        }
        return "";
    }

    private void showApp(final AppUsage app) {
        boolean blocked = getSharedPreferences("other", MODE_PRIVATE)
                .getBoolean(app.packageName, false) ||
                getSharedPreferences("wifi", MODE_PRIVATE)
                        .getBoolean(app.packageName, false);
        String[] actions = {
                getString(R.string.pm_restrict),
                getString(R.string.pm_allow),
                getString(R.string.data_app_info)
        };

        new AlertDialog.Builder(this)
                .setTitle(app.label)
                .setMessage(app.packageName + " · " + lastUsedText(app.lastUsed) +
                        (blocked ? "\n" + getString(R.string.pm_restricted, app.label) : ""))
                .setItems(actions, (dialog, which) -> {
                    if (which == 2) {
                        try {
                            startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.parse("package:" + app.packageName)));
                        } catch (Throwable ex) {
                            Toast.makeText(this, ex.toString(), Toast.LENGTH_LONG).show();
                        }
                    } else {
                        boolean block = (which == 0);
                        setMobileBlocked(app, block);
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void setMobileBlocked(AppUsage app, boolean blocked) {
        SharedPreferences other = getSharedPreferences("other", MODE_PRIVATE);
        SharedPreferences wifi = getSharedPreferences("wifi", MODE_PRIVATE);
        other.edit().putBoolean(app.packageName, blocked).apply();
        wifi.edit().putBoolean(app.packageName, blocked).apply();
        ServiceSinkhole.reload("power rule", this, false);
        Toast.makeText(this,
                getString(blocked ? R.string.pm_restricted : R.string.pm_unrestricted, app.label),
                Toast.LENGTH_SHORT).show();
    }

    private void restrictIdle() {
        new AsyncTask<Void, Void, Integer>() {
            @Override
            protected Integer doInBackground(Void... voids) {
                List<AppUsage> apps = getIdleApps(ActivityPower.this);
                SharedPreferences other = getSharedPreferences("other", MODE_PRIVATE);
                SharedPreferences wifi = getSharedPreferences("wifi", MODE_PRIVATE);
                SharedPreferences.Editor eo = other.edit();
                SharedPreferences.Editor ew = wifi.edit();
                for (AppUsage app : apps) {
                    eo.putBoolean(app.packageName, true);
                    ew.putBoolean(app.packageName, true);
                }
                eo.apply();
                ew.apply();
                ServiceSinkhole.reload("restrict idle", ActivityPower.this, false);
                return apps.size();
            }

            @Override
            protected void onPostExecute(Integer count) {
                if (isFinishing() || isDestroyed())
                    return;
                Toast.makeText(ActivityPower.this,
                        getString(R.string.pm_blocked_idle, count), Toast.LENGTH_SHORT).show();
                loadIdle();
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void confirmForceStop() {
        new AlertDialog.Builder(this)
                .setMessage(R.string.pm_confirm_force)
                .setPositiveButton(R.string.pm_force_stop, (dialog, which) -> forceStopIdle())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void forceStopIdle() {
        Toast.makeText(this, R.string.pm_force_stop_running, Toast.LENGTH_SHORT).show();

        new AsyncTask<Void, Void, Integer>() {
            @Override
            protected Integer doInBackground(Void... voids) {
                if (!hasRoot())
                    return -1;
                List<AppUsage> apps = getIdleApps(ActivityPower.this);
                int count = 0;
                for (AppUsage app : apps) {
                    if (app.system)
                        continue;
                    try {
                        Process process = Runtime.getRuntime().exec(
                                new String[]{"su", "-c", "am force-stop " + app.packageName});
                        boolean done = process.waitFor(4, TimeUnit.SECONDS);
                        if (!done)
                            process.destroy();
                        count++;
                    } catch (Throwable ex) {
                        Log.w(TAG, "Force stop " + app.packageName + ": " + ex);
                    }
                }
                return count;
            }

            @Override
            protected void onPostExecute(Integer count) {
                if (isFinishing() || isDestroyed())
                    return;
                if (count == null || count < 0)
                    Toast.makeText(ActivityPower.this,
                            R.string.pm_force_stop_failed, Toast.LENGTH_LONG).show();
                else {
                    Toast.makeText(ActivityPower.this,
                            getString(R.string.pm_force_stop_done, count), Toast.LENGTH_SHORT).show();
                    loadIdle();
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private boolean hasRoot() {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
            return process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0;
        } catch (Throwable ex) {
            return false;
        } finally {
            if (process != null)
                try {
                    process.destroy();
                } catch (Throwable ignored) {
                }
        }
    }

    private void showBloat() {
        new AsyncTask<Void, Void, List<ApplicationInfo>>() {
            @Override
            protected List<ApplicationInfo> doInBackground(Void... voids) {
                return getBloatApps(ActivityPower.this);
            }

            @Override
            protected void onPostExecute(final List<ApplicationInfo> bloat) {
                if (isFinishing() || isDestroyed())
                    return;
                if (bloat.isEmpty()) {
                    Toast.makeText(ActivityPower.this, R.string.pm_bloat_none, Toast.LENGTH_SHORT).show();
                    return;
                }

                final PackageManager pm = getPackageManager();
                final String[] labels = new String[bloat.size()];
                final boolean[] checked = new boolean[bloat.size()];
                SharedPreferences other = getSharedPreferences("other", MODE_PRIVATE);
                SharedPreferences wifi = getSharedPreferences("wifi", MODE_PRIVATE);
                for (int i = 0; i < bloat.size(); i++) {
                    labels[i] = bloat.get(i).loadLabel(pm).toString();
                    checked[i] = !other.getBoolean(bloat.get(i).packageName, false) &&
                            !wifi.getBoolean(bloat.get(i).packageName, false);
                }

                new AlertDialog.Builder(ActivityPower.this)
                        .setTitle(R.string.pm_bloat_found)
                        .setMultiChoiceItems(labels, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                        .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                            SharedPreferences.Editor eo = getSharedPreferences("other", MODE_PRIVATE).edit();
                            SharedPreferences.Editor ew = getSharedPreferences("wifi", MODE_PRIVATE).edit();
                            int count = 0;
                            for (int i = 0; i < bloat.size(); i++) {
                                if (!checked[i])
                                    continue;
                                eo.putBoolean(bloat.get(i).packageName, true);
                                ew.putBoolean(bloat.get(i).packageName, true);
                                count++;
                            }
                            eo.apply();
                            ew.apply();
                            ServiceSinkhole.reload("bloat block", ActivityPower.this, false);
                            Toast.makeText(ActivityPower.this, getString(R.string.pm_bloat_done, count),
                                    Toast.LENGTH_SHORT).show();
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void requestBattery() {
        try {
            startActivity(Keepalive.getBatteryOptimizationIntent(this));
        } catch (Throwable ex) {
            try {
                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (Throwable ex2) {
                Toast.makeText(this, R.string.pm_battery_unavailable, Toast.LENGTH_LONG).show();
            }
        }
    }

    private void openAutostart() {
        String[][] components = {
                {"com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"},
                {"com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"},
                {"com.coloros.safecenter", "com.coloros.safecenter.startupapp.StartupAppListActivity"},
                {"com.oppo.safe", "com.oppo.safe.permission.startup.StartupAppListActivity"},
                {"com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"},
                {"com.samsung.android.lool", "com.samsung.android.sm.ui.battery.BatteryActivity"}
        };
        for (String[] component : components) {
            try {
                Intent intent = new Intent();
                intent.setComponent(new ComponentName(component[0], component[1]));
                startActivity(intent);
                return;
            } catch (Throwable ignored) {
            }
        }
        Toast.makeText(this, R.string.pm_autostart_unavailable, Toast.LENGTH_LONG).show();
    }

    private String lastUsedText(long lastUsed) {
        if (lastUsed <= 0)
            return getString(R.string.pm_never);
        long diff = System.currentTimeMillis() - lastUsed;
        if (diff < 3600 * 1000L)
            return getString(R.string.pm_minutes, (int) (diff / (60 * 1000L)));
        if (diff < DAY)
            return getString(R.string.pm_hours, (int) (diff / (3600 * 1000L)));
        return getString(R.string.pm_days, (int) (diff / DAY));
    }

    private void addRowText(LinearLayout parent, String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextAppearance(this, android.R.style.TextAppearance_Small);
        view.setTextColor(getResources().getColor(R.color.colorGrayed));
        parent.addView(view);
    }

    private TextView addText(String text, boolean muted) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextAppearance(this, android.R.style.TextAppearance_Small);
        if (muted)
            view.setTextColor(getResources().getColor(R.color.colorGrayed));
        view.setPadding(0, 0, 0, Math.round(8 * getResources().getDisplayMetrics().density));
        content.addView(view);
        return view;
    }

    // ---- shared helpers ----

    public static List<AppUsage> getIdleApps(Context context) {
        List<AppUsage> list = new ArrayList<>();
        try {
            UsageStatsManager usm = (UsageStatsManager) context.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm == null)
                return list;

            long now = System.currentTimeMillis();
            List<UsageStats> stats = usm.queryUsageStats(
                    UsageStatsManager.INTERVAL_DAILY, now - 30 * DAY, now);
            if (stats == null)
                return list;

            Set<Integer> essentials = NetworkProfile.getEssentialUids(context);
            Set<String> seen = new HashSet<>();
            PackageManager pm = context.getPackageManager();

            Map<String, Long> lastUsed = new HashMap<>();
            for (UsageStats stat : stats) {
                String pkg = stat.getPackageName();
                if (pkg == null)
                    continue;
                Long old = lastUsed.get(pkg);
                long used = Math.max(stat.getLastTimeUsed(), old == null ? 0 : old);
                lastUsed.put(pkg, used);
            }

            for (Map.Entry<String, Long> entry : lastUsed.entrySet()) {
                String pkg = entry.getKey();
                long used = entry.getValue();
                if (used > now - IDLE_AFTER)
                    continue;
                if (pkg.equals(context.getPackageName()))
                    continue;
                if (seen.contains(pkg))
                    continue;

                ApplicationInfo info;
                try {
                    info = pm.getApplicationInfo(pkg, 0);
                } catch (Throwable ex) {
                    continue;
                }
                if (info.uid < 10000 || essentials.contains(info.uid))
                    continue;
                if ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0)
                    continue;

                AppUsage app = new AppUsage();
                app.uid = info.uid;
                app.packageName = pkg;
                app.label = info.loadLabel(pm).toString();
                app.icon = info.loadIcon(pm);
                app.system = false;
                app.lastUsed = used;
                list.add(app);
                seen.add(pkg);
            }

            Collections.sort(list, new Comparator<AppUsage>() {
                @Override
                public int compare(AppUsage a, AppUsage b) {
                    return Long.compare(a.lastUsed, b.lastUsed);
                }
            });
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
        return list;
    }

    public static List<ApplicationInfo> getBloatApps(Context context) {
        List<ApplicationInfo> list = new ArrayList<>();
        try {
            PackageManager pm = context.getPackageManager();
            Set<Integer> essentials = NetworkProfile.getEssentialUids(context);
            Set<Integer> seen = new HashSet<>();
            for (ApplicationInfo info : pm.getInstalledApplications(0)) {
                String pkg = info.packageName;
                if (pkg == null || essentials.contains(info.uid) || seen.contains(info.uid))
                    continue;
                String lower = pkg.toLowerCase();
                boolean bloat = false;
                for (String keyword : BLOAT_KEYWORDS)
                    if (lower.contains(keyword)) {
                        bloat = true;
                        break;
                    }
                if (bloat) {
                    list.add(info);
                    seen.add(info.uid);
                }
            }
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
        return list;
    }
}
