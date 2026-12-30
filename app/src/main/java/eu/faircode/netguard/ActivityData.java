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
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.AsyncTask;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.telephony.TelephonyManager;
import android.text.InputType;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import eu.faircode.netguard.License;
import eu.faircode.netguard.License.Tier;
import androidx.appcompat.widget.SwitchCompat;
import androidx.preference.PreferenceManager;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ActivityData extends AppCompatActivity {
    private static final String TAG = "NetGuard.DataUsage";

    private static final long DAY = 24 * 3600 * 1000L;
    private static final long MB = 1024 * 1024;

    private TextView tvSummary;
    private TextView tvPlan;
    private ProgressBar pbPlan;
    private TextView tvAccess;
    private TextView tvSaverStatus;
    private DataChartView chart;
    private SwitchCompat swSaver;
    private ListView lvData;
    private AdapterData adapter;
    private Spinner spPeriod;

    private int days = 7;
    private Result lastResult = null;
    private boolean access = false;
    private boolean saverBinding = false;

    private UsageStatsManager usm;
    private NetworkStatsManager nsm;

    private AsyncTask<Void, Void, Result> task = null;

    private final SimpleDateFormat dayFormat = new SimpleDateFormat("EEE", Locale.getDefault());

    private final CompoundButton.OnCheckedChangeListener saverListener =
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    if (saverBinding)
                        return;

                    SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ActivityData.this);
                    SharedPreferences.Editor editor = prefs.edit().putBoolean("ds_enabled", isChecked);
                    if (isChecked) {
                        editor.putBoolean("filter", true);
                        editor.putBoolean("filter_udp", true);
                    }
                    editor.apply();

                    if (isChecked && !Util.hasUsageAccess(ActivityData.this)) {
                        Toast.makeText(ActivityData.this, R.string.msg_foreground_usage, Toast.LENGTH_LONG).show();
                        try {
                            startActivity(Util.getUsageAccessIntent(ActivityData.this));
                        } catch (Throwable ex) {
                            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                        }
                    }

                    ServiceSinkhole.reload("data saver", ActivityData.this, false);
                    Toast.makeText(ActivityData.this,
                            isChecked ? R.string.msg_data_saver_enabled : R.string.msg_data_saver_disabled,
                            Toast.LENGTH_SHORT).show();
                    updateSaver();
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_data);
        GlassHelper.apply(this);

        getSupportActionBar().setTitle(R.string.data_title);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        usm = (UsageStatsManager) getSystemService(Context.USAGE_STATS_SERVICE);
        nsm = (NetworkStatsManager) getSystemService(Context.NETWORK_STATS_SERVICE);

        lvData = findViewById(R.id.lvData);
        adapter = new AdapterData(this);

        View header = getLayoutInflater().inflate(R.layout.header_data, lvData, false);
        lvData.addHeaderView(header, null, false);
        lvData.setAdapter(adapter);

        spPeriod = header.findViewById(R.id.spPeriod);
        tvSummary = header.findViewById(R.id.tvSummary);
        tvPlan = header.findViewById(R.id.tvPlan);
        pbPlan = header.findViewById(R.id.pbPlan);
        tvPlan.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                if (!License.isFeatureAccessible(ActivityData.this, Tier.BUDGET)) {
                    Toast.makeText(ActivityData.this, R.string.upgrade_required, Toast.LENGTH_LONG).show();
                    return;
                }
                startActivity(new Intent(ActivityData.this, ActivitySettings.class)
                        .putExtra(ActivitySettings.EXTRA_SCREEN, "screen_plan"));
            }
        });
        tvAccess = header.findViewById(R.id.tvAccess);
        tvSaverStatus = header.findViewById(R.id.tvSaverStatus);
        chart = header.findViewById(R.id.chart);
        swSaver = header.findViewById(R.id.swSaver);
        swSaver.setOnCheckedChangeListener(saverListener);

        tvAccess.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                try {
                    startActivity(Util.getUsageAccessIntent(ActivityData.this));
                } catch (Throwable ex) {
                    Toast.makeText(ActivityData.this, ex.toString(), Toast.LENGTH_LONG).show();
                }
            }
        });

        ArrayAdapter<CharSequence> periods = ArrayAdapter.createFromResource(
                this, R.array.data_periods, android.R.layout.simple_spinner_item);
        periods.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spPeriod.setAdapter(periods);
        spPeriod.setSelection(1);
        spPeriod.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                int selected = (position == 0 ? 0 : position == 1 ? 7 : position == 2 ? 30 : -1);
                boolean wantsLite = (selected < 0 || selected > 7);
                if (wantsLite && !License.isFeatureAccessible(ActivityData.this, Tier.LITE)) {
                    Toast.makeText(ActivityData.this, R.string.upgrade_required, Toast.LENGTH_LONG).show();
                    spPeriod.setSelection(1);
                    return;
                }
                if (selected != days) {
                    days = selected;
                    reload();
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        lvData.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                int index = position - lvData.getHeaderViewsCount();
                if (index < 0 || index >= adapter.getCount())
                    return;
                Object item = adapter.getItem(index);
                if (item instanceof AppUsage)
                    showApp((AppUsage) item);
            }
        });

        updateSaver();
        reload();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateSaver();

        boolean now = Util.hasUsageAccess(this);
        if (now != access)
            reload();
    }

    @Override
    protected void onDestroy() {
        if (task != null)
            task.cancel(true);
        super.onDestroy();
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        if (item.getItemId() == R.id.menu_data_export) {
            if (!License.isFeatureAccessible(this, Tier.LITE)) {
                Toast.makeText(this, R.string.upgrade_required, Toast.LENGTH_LONG).show();
                return true;
            }
            exportCsv();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void updateSaver() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        boolean enabled = prefs.getBoolean("ds_enabled", true);

        saverBinding = true;
        swSaver.setChecked(enabled);
        saverBinding = false;

        if (!enabled)
            tvSaverStatus.setText(R.string.data_saver_off);
        else if (!Util.hasUsageAccess(this))
            tvSaverStatus.setText(R.string.data_saver_no_access);
        else if (Util.isMeteredNetwork(this))
            tvSaverStatus.setText(R.string.data_saver_on);
        else
            tvSaverStatus.setText(R.string.data_saver_wifi);
    }

    private void reload() {
        if (task != null)
            task.cancel(true);

        access = Util.hasUsageAccess(this);
        tvAccess.setVisibility(access ? View.GONE : View.VISIBLE);

        task = new AsyncTask<Void, Void, Result>() {
            @Override
            protected Result doInBackground(Void... voids) {
                try {
                    return load();
                } catch (Throwable ex) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    return new Result();
                }
            }

            @Override
            protected void onPostExecute(Result result) {
                if (!isFinishing() && !isDestroyed())
                    bind(result);
            }
        };
        task.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private Result load() {
        Result result = new Result();
        long now = System.currentTimeMillis();
        long todayStart = startOfDay(now);
        long periodStart = (days <= 0 ? 0 : now - days * DAY);

        PackageManager pm = getPackageManager();

        // Last used per package
        Map<String, Long> lastUsed = new HashMap<>();
        if (access && usm != null) {
            try {
                List<UsageStats> stats = usm.queryUsageStats(
                        UsageStatsManager.INTERVAL_DAILY, now - 30 * DAY, now);
                if (stats != null)
                    for (UsageStats stat : stats)
                        lastUsed.put(stat.getPackageName(), stat.getLastTimeUsed());
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }

        Map<Integer, AppUsage> map = new HashMap<>();
        boolean fromSystem = false;

        if (access && nsm != null) {
            try {
                String subscriber = getSubscriberId();

                Map<Integer, NetAgg> mobilePeriod = query(
                        ConnectivityManager.TYPE_MOBILE, subscriber, periodStart, now, todayStart);
                Map<Integer, NetAgg> wifiPeriod = query(
                        ConnectivityManager.TYPE_WIFI, null, periodStart, now, todayStart);
                Map<Integer, NetAgg> mobile7 = query(
                        ConnectivityManager.TYPE_MOBILE, subscriber, now - 7 * DAY, now, todayStart);
                Map<Integer, NetAgg> wifi7 = query(
                        ConnectivityManager.TYPE_WIFI, null, now - 7 * DAY, now, todayStart);

                for (Map.Entry<Integer, NetAgg> entry : mobilePeriod.entrySet()) {
                    AppUsage app = getApp(map, entry.getKey());
                    app.mobile = entry.getValue().rx + entry.getValue().tx;
                    app.mobileRx = entry.getValue().rx;
                    app.mobileTx = entry.getValue().tx;
                    result.mobile += app.mobile;
                }

                for (Map.Entry<Integer, NetAgg> entry : wifiPeriod.entrySet()) {
                    AppUsage app = getApp(map, entry.getKey());
                    app.wifi = entry.getValue().rx + entry.getValue().tx;
                    result.wifi += app.wifi;
                }

                for (Map.Entry<Integer, NetAgg> entry : mobile7.entrySet()) {
                    AppUsage app = getApp(map, entry.getKey());
                    NetAgg agg = entry.getValue();
                    app.mobile7 = agg.rx + agg.tx;
                    app.mobile7Rx = agg.rx;
                    app.mobile7Tx = agg.tx;
                    app.todayMobile = agg.daily[6];
                    app.prev6Mobile = agg.daily[0] + agg.daily[1] + agg.daily[2] +
                            agg.daily[3] + agg.daily[4] + agg.daily[5];
                    System.arraycopy(agg.daily, 0, app.dailyMobile, 0, 7);
                }

                if (!mobile7.isEmpty()) {
                    for (NetAgg agg : mobile7.values())
                        for (int i = 0; i < 7; i++)
                            result.dailyMobile[i] += agg.daily[i];
                    fromSystem = true;
                }
                for (NetAgg agg : wifi7.values())
                    for (int i = 0; i < 7; i++)
                        result.dailyWifi[i] += agg.daily[i];
            } catch (Throwable ex) {
                Log.e(TAG, "Network stats " + ex + "\n" + Log.getStackTraceString(ex));
                fromSystem = false;
                map.clear();
            }
        }

        // Fallback: NetGuard's own access counters
        if (!fromSystem && map.isEmpty()) {
            try (Cursor cursor = DatabaseHelper.getInstance(this).getAccessTotals()) {
                int colUid = cursor.getColumnIndex("uid");
                int colSent = cursor.getColumnIndex("sent");
                int colReceived = cursor.getColumnIndex("received");
                while (cursor.moveToNext()) {
                    int uid = cursor.getInt(colUid);
                    long sent = cursor.getLong(colSent);
                    long received = cursor.getLong(colReceived);
                    AppUsage app = getApp(map, uid);
                    app.mobile = sent + received;
                    app.mobileTx = sent;
                    app.mobileRx = received;
                    result.mobile += app.mobile;
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }

        result.fromSystem = fromSystem;

        // Describe the apps
        Iterator<Map.Entry<Integer, AppUsage>> iterator = map.entrySet().iterator();
        while (iterator.hasNext()) {
            AppUsage app = iterator.next().getValue();
            if (app.uid < 10000) {
                iterator.remove();
                continue;
            }

            String[] packages = pm.getPackagesForUid(app.uid);
            if (packages == null || packages.length == 0) {
                iterator.remove();
                continue;
            }

            String pkg = packages[0];
            ApplicationInfo info = null;
            try {
                info = pm.getApplicationInfo(pkg, 0);
            } catch (PackageManager.NameNotFoundException ignored) {
            }
            if (info == null) {
                iterator.remove();
                continue;
            }

            app.packageName = pkg;
            try {
                app.label = info.loadLabel(pm).toString();
            } catch (Throwable ex) {
                app.label = pkg;
            }
            app.system = ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
            try {
                app.icon = info.loadIcon(pm);
            } catch (Throwable ignored) {
            }
            app.launchable = (pm.getLaunchIntentForPackage(pkg) != null);
            Long used = lastUsed.get(pkg);
            app.lastUsed = (used == null ? 0 : used);

            if (app.total() <= 0) {
                iterator.remove();
                continue;
            }

            // Unusual data use (spyware-like patterns)
            if (!app.system) {
                double prevAvg = app.prev6Mobile / 6.0;
                if (app.todayMobile > 20 * MB &&
                        app.todayMobile > Math.max(3 * prevAvg, 5 * MB)) {
                    app.flags.add(getString(R.string.flag_spike, formatBytes(app.todayMobile)));
                    app.score += 3;
                }
                if (app.mobile7Tx > 5 * MB && app.mobile7Tx > 2.5 * app.mobile7Rx) {
                    int percent = (int) (100L * app.mobile7Tx /
                            Math.max(1, app.mobile7Tx + app.mobile7Rx));
                    app.flags.add(getString(R.string.flag_upload, percent));
                    app.score += 2;
                }
                if (app.launchable && app.lastUsed > 0 &&
                        now - app.lastUsed > 3 * DAY && app.mobile7 > 5 * MB) {
                    int daysAgo = (int) ((now - app.lastUsed) / DAY);
                    app.flags.add(getString(R.string.flag_idle,
                            daysAgo, formatBytes(app.mobile7Tx)));
                    app.score += 2;
                }
            }
        }

        result.apps = new ArrayList<>(map.values());
        Collections.sort(result.apps, new Comparator<AppUsage>() {
            @Override
            public int compare(AppUsage a, AppUsage b) {
                int c = Long.compare(b.mobile, a.mobile);
                if (c != 0)
                    return c;
                c = Long.compare(b.wifi, a.wifi);
                if (c != 0)
                    return c;
                return a.label.compareToIgnoreCase(b.label);
            }
        });

        result.suspicious = new ArrayList<>();
        for (AppUsage app : result.apps)
            if (app.score >= 2)
                result.suspicious.add(app);
        Collections.sort(result.suspicious, new Comparator<AppUsage>() {
            @Override
            public int compare(AppUsage a, AppUsage b) {
                int c = Integer.compare(b.score, a.score);
                if (c != 0)
                    return c;
                return Long.compare(b.total(), a.total());
            }
        });

        // Chart labels
        result.labels = new String[7];
        for (int i = 0; i < 7; i++)
            result.labels[i] = dayFormat.format(new Date(todayStart - (6 - i) * DAY));

        try {
            result.plan = DataPlan.getStatus(this);
        } catch (Throwable ex) {
            Log.e(TAG, "Data plan " + ex + "\n" + Log.getStackTraceString(ex));
        }

        return result;
    }

    private Map<Integer, NetAgg> query(int type, String subscriber,
                                       long start, long end, long todayStart) {
        Map<Integer, NetAgg> map = new HashMap<>();
        NetworkStats stats = null;
        try {
            stats = nsm.querySummary(type, subscriber, start, end);
        } catch (Throwable ex) {
            Log.w(TAG, "Query " + type + " failed: " + ex);
            if (subscriber != null) {
                try {
                    stats = nsm.querySummary(type, null, start, end);
                } catch (Throwable ex2) {
                    Log.w(TAG, "Query " + type + " without subscriber failed: " + ex2);
                }
            }
        }

        if (stats == null)
            return map;

        NetworkStats.Bucket bucket = new NetworkStats.Bucket();
        while (stats.hasNextBucket()) {
            if (!stats.getNextBucket(bucket))
                break;

            int uid = bucket.getUid();
            if (uid < 0)
                continue;

            long rx = bucket.getRxBytes();
            long tx = bucket.getTxBytes();
            if (rx <= 0 && tx <= 0)
                continue;

            NetAgg agg = map.get(uid);
            if (agg == null) {
                agg = new NetAgg();
                map.put(uid, agg);
            }
            agg.rx += rx;
            agg.tx += tx;

            long bucketDay = startOfDay(bucket.getStartTimeStamp());
            int index = 6 - (int) ((todayStart - bucketDay) / DAY);
            if (index >= 0 && index < 7)
                agg.daily[index] += rx + tx;
        }

        return map;
    }

    private void bind(Result result) {
        lastResult = result;
        tvSummary.setText(getString(R.string.data_summary,
                formatBytes(result.mobile), formatBytes(result.wifi)));
        chart.setData(result.dailyMobile, result.dailyWifi, result.labels);
        bindPlan(result.plan);

        List<Object> items = new ArrayList<>();
        long max = 1;
        for (AppUsage app : result.apps)
            max = Math.max(max, app.total());

        if (!result.suspicious.isEmpty() && License.isFeatureAccessible(this, Tier.PRO)) {
            items.add(new String[]{
                    getString(R.string.data_suspicious_title),
                    getString(R.string.data_suspicious_summary)});
            items.addAll(result.suspicious);
            items.add(new String[]{getString(R.string.data_top_title), null});
        } else if (!result.apps.isEmpty())
            items.add(new String[]{getString(R.string.data_top_title), null});

        if (result.apps.isEmpty())
            items.add(new String[]{getString(R.string.data_empty), null});
        else
            items.addAll(result.apps);

        adapter.setItems(items, max);
    }

    private void bindPlan(DataPlan.Status plan) {
        if (plan == null || !plan.configured()) {
            tvPlan.setText(getString(R.string.plan_card_title) + "\n" + getString(R.string.plan_card_off));
            pbPlan.setVisibility(View.GONE);
            return;
        }

        if (!plan.access) {
            tvPlan.setText(getString(R.string.plan_card_title) + "\n" + getString(R.string.plan_card_no_access));
            pbPlan.setVisibility(View.GONE);
            return;
        }

        StringBuilder sb = new StringBuilder(getString(R.string.plan_card_title));
        if (plan.dayLimit > 0)
            sb.append("\n").append(getString(R.string.plan_card_line,
                    getString(R.string.plan_status_day),
                    formatBytes(plan.dayUsed), formatBytes(plan.dayLimit)));
        if (plan.weekLimit > 0)
            sb.append("\n").append(getString(R.string.plan_card_line,
                    getString(R.string.plan_status_week),
                    formatBytes(plan.weekUsed), formatBytes(plan.weekLimit)));
        if (plan.monthLimit > 0)
            sb.append("\n").append(getString(R.string.plan_card_line,
                    getString(R.string.plan_status_month),
                    formatBytes(plan.monthUsed), formatBytes(plan.monthLimit)));
        tvPlan.setText(sb.toString());

        long used;
        long limit;
        if (plan.monthLimit > 0) {
            used = plan.monthUsed;
            limit = plan.monthLimit;
        } else if (plan.weekLimit > 0) {
            used = plan.weekUsed;
            limit = plan.weekLimit;
        } else {
            used = plan.dayUsed;
            limit = plan.dayLimit;
        }

        pbPlan.setProgress(limit > 0 ? (int) Math.min(1000, 1000L * used / limit) : 0);
        pbPlan.setVisibility(View.VISIBLE);
    }

    private void showApp(final AppUsage app) {
        StringBuilder message = new StringBuilder();
        message.append(getString(R.string.data_detail,
                formatBytes(app.mobile),
                formatBytes(app.wifi),
                formatBytes(app.mobileTx),
                formatBytes(app.mobileRx),
                getLastUsedText(app.lastUsed)));

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        String capValue = prefs.getString("cap." + app.packageName, "0");
        long capMb = 0;
        try {
            capMb = Long.parseLong(capValue.trim());
        } catch (Throwable ignored) {
        }
        if (capMb > 0)
            message.append("\n\n").append(getString(R.string.cap_today,
                    formatBytes(app.todayMobile), formatBytes(capMb * MB)));
        else
            message.append("\n\n").append(getString(R.string.cap_none));

        for (String flag : app.flags)
            message.append("\n\n").append(flag);

        final String[] actions = {
                getString(R.string.cap_set),
                getString(R.string.data_block_mobile),
                getString(R.string.data_allow_mobile),
                getString(R.string.data_app_info)
        };

        new AlertDialog.Builder(this)
                .setTitle(app.label)
                .setMessage(message.toString())
                .setItems(actions, (dialog, which) -> {
                    if (which == 0)
                        showCap(app);
                    else if (which == 1)
                        setMobileBlocked(app, true);
                    else if (which == 2)
                        setMobileBlocked(app, false);
                    else
                        openAppInfo(app);
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void openAppInfo(AppUsage app) {
        try {
            Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + app.packageName));
            startActivity(intent);
        } catch (Throwable ex) {
            Toast.makeText(ActivityData.this, ex.toString(), Toast.LENGTH_LONG).show();
        }
    }

    private void showCap(final AppUsage app) {
        if (!License.isFeatureAccessible(this, Tier.BUDGET)) {
            Toast.makeText(this, R.string.upgrade_required, Toast.LENGTH_LONG).show();
            return;
        }
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setHint(R.string.cap_hint);
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        input.setText(prefs.getString("cap." + app.packageName, "0"));
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        input.setPadding(pad, pad, pad, pad);

        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.cap_title, app.label))
                .setView(input)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    String value = input.getText().toString().trim();
                    if (value.length() == 0)
                        value = "0";
                    prefs.edit().putString("cap." + app.packageName, value).apply();
                    ServiceSinkhole.reload("app cap", ActivityData.this, false);
                    Toast.makeText(ActivityData.this,
                            getString(R.string.cap_saved, app.label, value),
                            Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.data, menu);
        return true;
    }

    private void exportCsv() {
        Result result = lastResult;
        if (result == null || result.apps.isEmpty()) {
            Toast.makeText(this, R.string.data_export_empty, Toast.LENGTH_SHORT).show();
            return;
        }

        StringBuilder csv = new StringBuilder();
        csv.append("app,package,mobile_bytes,wifi_bytes,mobile_tx,last_used\n");
        for (AppUsage app : result.apps) {
            csv.append(quote(app.label)).append(",")
                    .append(quote(app.packageName)).append(",")
                    .append(app.mobile).append(",")
                    .append(app.wifi).append(",")
                    .append(app.mobileTx).append(",")
                    .append(app.lastUsed == 0 ? "" : app.lastUsed).append("\n");
        }

        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/csv");
            intent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.data_export_subject));
            intent.putExtra(Intent.EXTRA_TEXT, csv.toString());
            startActivity(Intent.createChooser(intent, getString(R.string.data_export)));
        } catch (Throwable ex) {
            Toast.makeText(this, ex.toString(), Toast.LENGTH_LONG).show();
        }
    }

    private String quote(String value) {
        if (value == null)
            return "";
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    private void setMobileBlocked(AppUsage app, boolean blocked) {
        SharedPreferences other = getSharedPreferences("other", MODE_PRIVATE);
        other.edit().putBoolean(app.packageName, blocked).apply();
        ServiceSinkhole.reload("data usage rule", this, false);
        Toast.makeText(this,
                getString(blocked ? R.string.data_blocked : R.string.data_allowed, app.label),
                Toast.LENGTH_SHORT).show();
    }

    private String getLastUsedText(long lastUsed) {
        if (lastUsed <= 0)
            return getString(R.string.data_last_never);
        long diff = System.currentTimeMillis() - lastUsed;
        if (diff < 3600 * 1000L)
            return getString(R.string.data_last_today);
        if (diff < DAY)
            return getString(R.string.data_last_hours, (int) (diff / (3600 * 1000L)));
        return getString(R.string.data_last_days, (int) (diff / DAY));
    }

    private String getSubscriberId() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            return null;
        try {
            TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
            return (tm == null ? null : tm.getSubscriberId());
        } catch (Throwable ex) {
            return null;
        }
    }

    private AppUsage getApp(Map<Integer, AppUsage> map, int uid) {
        AppUsage app = map.get(uid);
        if (app == null) {
            app = new AppUsage();
            app.uid = uid;
            map.put(uid, app);
        }
        return app;
    }

    private static long startOfDay(long time) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(time);
        calendar.set(Calendar.HOUR_OF_DAY, 0);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        return calendar.getTimeInMillis();
    }

    public static String formatBytes(long bytes) {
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

    private static class NetAgg {
        long rx = 0;
        long tx = 0;
        final long[] daily = new long[7];
    }

    private static class Result {
        DataPlan.Status plan = null;
        long mobile = 0;
        long wifi = 0;
        boolean fromSystem = false;
        List<AppUsage> apps = new ArrayList<>();
        List<AppUsage> suspicious = new ArrayList<>();
        long[] dailyMobile = new long[7];
        long[] dailyWifi = new long[7];
        String[] labels = new String[7];
    }
}
