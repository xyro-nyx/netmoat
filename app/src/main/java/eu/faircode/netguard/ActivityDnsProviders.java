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

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.AsyncTask;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.preference.PreferenceManager;
import androidx.appcompat.widget.SwitchCompat;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class ActivityDnsProviders extends AppCompatActivity {
    private static final String TAG = "NetGuard.DnsProviders";

    private LinearLayout content;
    private SharedPreferences prefs;
    private TextView tvActive;
    private TextView tvBenchmark;

    private final Map<String, TextView> latencyViews = new HashMap<>();
    private boolean benchmarking = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        if (!License.isFeatureAccessible(this, License.Tier.PRO)) {
            Toast.makeText(this, R.string.upgrade_required, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        setContentView(R.layout.activity_scroll);
        GlassHelper.apply(this);

        getSupportActionBar().setTitle(R.string.dns_title);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        content = findViewById(R.id.llContent);
        prefs = PreferenceManager.getDefaultSharedPreferences(this);
        build();
    }

    @Override
    public boolean onSupportNavigateUp() {
        finish();
        return true;
    }

    private void build() {
        content.removeAllViews();
        latencyViews.clear();

        String active = DnsCatalog.getActive(this);
        tvActive = addText(getString(R.string.dns_active,
                active == null ? getString(R.string.dns_default) : active), false);
        tvActive.setTextAppearance(this, android.R.style.TextAppearance_Medium);

        addText(DnsTelemetry.describeWithReason(this), true);

        addText(getString(R.string.smartdns_mode_title), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);

        final TextView tvMode = addText(smartModeLabel(SmartDnsEngine.getMode(this)), true);
        LinearLayout smartActions = new LinearLayout(this);
        smartActions.setOrientation(LinearLayout.HORIZONTAL);

        android.widget.Button btnMode = new android.widget.Button(this);
        btnMode.setText(R.string.smartdns_mode_title);
        btnMode.setOnClickListener(v -> {
            String[] modes = {SmartDnsEngine.MODE_OFF, SmartDnsEngine.MODE_SPEED,
                    SmartDnsEngine.MODE_SECURITY, SmartDnsEngine.MODE_PRIVACY};
            String current = SmartDnsEngine.getMode(ActivityDnsProviders.this);
            int idx = 0;
            for (int i = 0; i < modes.length; i++)
                if (modes[i].equals(current))
                    idx = i;
            String next = modes[(idx + 1) % modes.length];
            SmartDnsEngine.setMode(ActivityDnsProviders.this, next);
            tvMode.setText(smartModeLabel(next));
            Toast.makeText(ActivityDnsProviders.this,
                    getString(R.string.smartdns_mode_changed, smartModeLabel(next)),
                    Toast.LENGTH_SHORT).show();
        });
        smartActions.addView(btnMode);

        android.widget.Button btnSwitch = new android.widget.Button(this);
        btnSwitch.setText(R.string.smartdns_switch_now);
        btnSwitch.setOnClickListener(v -> {
            SmartDnsEngine.runAsync(ActivityDnsProviders.this, "manual switch now", true);
            Toast.makeText(ActivityDnsProviders.this,
                    R.string.dns_benchmark_running, Toast.LENGTH_SHORT).show();
            content.postDelayed(() -> build(), 4000);
        });
        smartActions.addView(btnSwitch);
        content.addView(smartActions);

        LinearLayout captiveRow = new LinearLayout(this);
        captiveRow.setOrientation(LinearLayout.HORIZONTAL);
        android.widget.TextView tvCaptive = new android.widget.TextView(this);
        tvCaptive.setText(R.string.smartdns_captive_fallback);
        tvCaptive.setTextAppearance(this, android.R.style.TextAppearance_Small);
        tvCaptive.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        captiveRow.addView(tvCaptive);
        SwitchCompat swCaptive = new SwitchCompat(this);
        swCaptive.setChecked(prefs.getBoolean(SmartDnsEngine.PREF_CAPTIVE_FALLBACK, true));
        swCaptive.setOnCheckedChangeListener((button, checked) ->
                prefs.edit().putBoolean(SmartDnsEngine.PREF_CAPTIVE_FALLBACK, checked).apply());
        captiveRow.addView(swCaptive);
        content.addView(captiveRow);

        LinearLayout fpRow = new LinearLayout(this);
        fpRow.setOrientation(LinearLayout.HORIZONTAL);
        android.widget.TextView tvFp = new android.widget.TextView(this);
        tvFp.setText(R.string.dns_fingerprint_block);
        tvFp.setTextAppearance(this, android.R.style.TextAppearance_Small);
        tvFp.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        fpRow.addView(tvFp);
        SwitchCompat swFp = new SwitchCompat(this);
        swFp.setChecked(prefs.getBoolean("use_fingerprint", false));
        swFp.setOnCheckedChangeListener((button, checked) -> {
            prefs.edit().putBoolean("use_fingerprint", checked).apply();
            ServiceSinkhole.reload("fingerprint " + checked, ActivityDnsProviders.this, false);
            Toast.makeText(ActivityDnsProviders.this,
                    checked ? R.string.dns_fingerprint_on : R.string.dns_fingerprint_off,
                    Toast.LENGTH_SHORT).show();
        });
        fpRow.addView(swFp);
        content.addView(fpRow);

        tvBenchmark = addText(getString(R.string.dns_benchmark_note), true);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);

        android.widget.Button bench = new android.widget.Button(this);
        bench.setText(R.string.dns_benchmark_all);
        bench.setOnClickListener(v -> benchmarkAll());
        actions.addView(bench);

        android.widget.Button system = new android.widget.Button(this);
        system.setText(R.string.dns_use_system);
        system.setOnClickListener(v -> {
            DnsCatalog.clear(this);
            build();
            Toast.makeText(this, R.string.dns_use_system, Toast.LENGTH_SHORT).show();
        });
        actions.addView(system);

        content.addView(actions);

        addText(getString(R.string.dns_branches), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);

        String lastProvider = null;
        for (final DnsCatalog.Branch branch : DnsCatalog.getBranches()) {
            if (!branch.provider.equals(lastProvider)) {
                lastProvider = branch.provider;
                TextView header = new TextView(this);
                header.setText(branch.provider);
                header.setTextAppearance(this, android.R.style.TextAppearance_Small);
                header.setTextColor(getResources().getColor(R.color.colorGrayed));
                header.setPadding(0, Math.round(12 * getResources().getDisplayMetrics().density),
                        0, Math.round(2 * getResources().getDisplayMetrics().density));
                content.addView(header);
            }

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            int pad = Math.round(8 * getResources().getDisplayMetrics().density);
            row.setPadding(0, pad, 0, pad);
            row.setBackgroundResource(android.R.drawable.list_selector_background);

            LinearLayout texts = new LinearLayout(this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setLayoutParams(new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));

            TextView tvName = new TextView(this);
            tvName.setText(branch.name);
            tvName.setTextAppearance(this, android.R.style.TextAppearance_Medium);

            TextView tvDetail = new TextView(this);
            tvDetail.setText(branch.ip4.length > 0
                    ? branch.ip4[0] + (branch.dot != null ? " · DoT" : "")
                    : (branch.dot != null ? branch.dot : branch.doh));
            tvDetail.setTextAppearance(this, android.R.style.TextAppearance_Small);
            tvDetail.setTextColor(getResources().getColor(R.color.colorGrayed));

            texts.addView(tvName);
            texts.addView(tvDetail);

            TextView tvLatency = new TextView(this);
            tvLatency.setText("–");
            tvLatency.setTextAppearance(this, android.R.style.TextAppearance_Small);
            tvLatency.setPadding(pad, 0, 0, 0);
            latencyViews.put(branch.getKey(), tvLatency);

            row.addView(texts);
            row.addView(tvLatency);
            row.setOnClickListener(v -> showBranch(branch));
            content.addView(row);
        }

        addText(getString(R.string.dns_custom_title), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);

        List<DnsCatalog.Custom> custom = DnsCatalog.getCustom(this);
        if (custom.isEmpty())
            addText(getString(R.string.dns_add_custom), true);
        for (final DnsCatalog.Custom item : custom) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            int pad = Math.round(8 * getResources().getDisplayMetrics().density);
            row.setPadding(0, pad, 0, pad);
            row.setBackgroundResource(android.R.drawable.list_selector_background);

            TextView tvName = new TextView(this);
            tvName.setText(item.label + " · " + item.type.toUpperCase());
            tvName.setTextAppearance(this, android.R.style.TextAppearance_Medium);

            TextView tvDetail = new TextView(this);
            tvDetail.setText(item.value);
            tvDetail.setTextAppearance(this, android.R.style.TextAppearance_Small);
            tvDetail.setTextColor(getResources().getColor(R.color.colorGrayed));

            row.addView(tvName);
            row.addView(tvDetail);
            row.setOnClickListener(v -> showCustom(item));
            content.addView(row);
        }

        android.widget.Button add = new android.widget.Button(this);
        add.setText(R.string.dns_add_custom);
        add.setOnClickListener(v -> editCustom(null));
        content.addView(add);

        addText(getString(R.string.dns_encrypted_note), true);

        android.widget.Button privateDns = new android.widget.Button(this);
        privateDns.setText(R.string.dns_set_private);
        privateDns.setOnClickListener(v -> {
            try {
                startActivity(new Intent("android.settings.PRIVATE_DNS_SETTINGS"));
            } catch (Throwable ex) {
                try {
                    startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
                } catch (Throwable ex2) {
                    Toast.makeText(this, R.string.dns_private_unsupported, Toast.LENGTH_LONG).show();
                }
            }
        });
        content.addView(privateDns);

        addText(getString(R.string.dns_failover_note), true);
    }

    private void showBranch(final DnsCatalog.Branch branch) {
        if (branch.ip4.length == 0 && branch.ip6.length == 0 &&
                (branch.doh != null || branch.dot != null || branch.doq != null)) {
            showUpstreamPrompt(branch);
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle(branch.provider)
                .setMessage(branch.detail())
                .setPositiveButton(R.string.dns_use, (dialog, which) -> {
                    DnsCatalog.apply(this, branch);
                    build();
                    Toast.makeText(this,
                            getString(R.string.dns_applied, branch.provider + " · " + branch.name),
                            Toast.LENGTH_SHORT).show();
                })
                .setNeutralButton(R.string.dns_benchmark_all, (dialog, which) -> benchmarkBranch(branch))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void showUpstreamPrompt(final DnsCatalog.Branch branch) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);

        final EditText value = new EditText(this);
        value.setHint(R.string.dns_value_hint);
        value.setInputType(InputType.TYPE_CLASS_TEXT);
        value.setText(branch.doh != null ? branch.doh : (branch.dot != null ? branch.dot : branch.doq));
        layout.addView(value);

        new AlertDialog.Builder(this)
                .setTitle(branch.provider + " · " + branch.name)
                .setMessage(R.string.dns_profile_prompt)
                .setView(layout)
                .setPositiveButton(R.string.dns_use, (dialog, which) -> {
                    String endpoint = value.getText().toString().trim();
                    if (endpoint.length() == 0) {
                        Toast.makeText(this, R.string.dns_invalid, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String type;
                    if (endpoint.startsWith("https://") || endpoint.startsWith("http://"))
                        type = "doh";
                    else if (endpoint.startsWith("quic://"))
                        type = "doq";
                    else
                        type = "dot";
                    DnsCatalog.applyUpstream(this, branch.provider, branch.name, type, endpoint);
                    build();
                    Toast.makeText(this,
                            getString(R.string.dns_applied, branch.provider + " · " + branch.name),
                            Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void showCustom(final DnsCatalog.Custom item) {
        new AlertDialog.Builder(this)
                .setTitle(item.label)
                .setMessage(item.detail())
                .setPositiveButton(R.string.dns_use, (dialog, which) -> {
                    DnsCatalog.applyCustom(this, item);
                    build();
                    Toast.makeText(this,
                            getString(R.string.dns_applied, item.label),
                            Toast.LENGTH_SHORT).show();
                })
                .setNeutralButton(R.string.dns_remove, (dialog, which) -> {
                    DnsCatalog.removeCustom(this, item);
                    build();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void editCustom(final DnsCatalog.Custom existing) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);

        final EditText label = new EditText(this);
        label.setHint(R.string.dns_label);
        if (existing != null)
            label.setText(existing.label);

        final EditText value = new EditText(this);
        value.setHint(R.string.dns_value_hint);
        value.setInputType(InputType.TYPE_CLASS_TEXT);
        if (existing != null)
            value.setText(existing.value);

        final android.widget.Spinner type = new android.widget.Spinner(this);
        final String[] types = {"ip4", "ip6", "doh", "dot", "doq"};
        android.widget.ArrayAdapter<String> adapter = new android.widget.ArrayAdapter<>(
                this, android.R.layout.simple_spinner_dropdown_item, types);
        type.setAdapter(adapter);
        if (existing != null)
            for (int i = 0; i < types.length; i++)
                if (types[i].equals(existing.type))
                    type.setSelection(i);

        layout.addView(label);
        layout.addView(type);
        layout.addView(value);

        new AlertDialog.Builder(this)
                .setTitle(R.string.dns_add_custom)
                .setView(layout)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    String name = label.getText().toString().trim();
                    String endpoint = value.getText().toString().trim();
                    String kind = types[type.getSelectedItemPosition()];
                    if (name.length() == 0)
                        name = endpoint;

                    if (endpoint.length() == 0) {
                        Toast.makeText(this, R.string.dns_invalid, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (("ip4".equals(kind) || "ip6".equals(kind)) &&
                            !DnsCatalog.isValidIp(endpoint)) {
                        Toast.makeText(this, R.string.dns_invalid, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if ("ip4".equals(kind) && !DnsCatalog.is4(endpoint)) {
                        Toast.makeText(this, R.string.dns_invalid, Toast.LENGTH_SHORT).show();
                        return;
                    }

                    if (existing != null)
                        DnsCatalog.removeCustom(this, existing);
                    DnsCatalog.addCustom(this, name, kind, endpoint);
                    build();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void benchmarkBranch(final DnsCatalog.Branch branch) {
        new AsyncTask<Void, Void, Long>() {
            @Override
            protected Long doInBackground(Void... voids) {
                return DnsCatalog.measure(branch);
            }

            @Override
            protected void onPostExecute(Long ms) {
                TextView view = latencyViews.get(branch.getKey());
                if (view != null)
                    view.setText(ms < 0
                            ? getString(R.string.dns_unreachable)
                            : getString(R.string.dns_ms, ms));
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void benchmarkAll() {
        if (benchmarking)
            return;
        benchmarking = true;
        tvBenchmark.setText(R.string.dns_benchmark_running);

        final List<DnsCatalog.Branch> branches = new ArrayList<>(DnsCatalog.getBranches());
        final List<DnsCatalog.Custom> customs = new ArrayList<>(DnsCatalog.getCustom(this));
        final Map<String, Long> results = new java.util.concurrent.ConcurrentHashMap<>();

        new AsyncTask<Void, Void, Void>() {
            @Override
            protected Void doInBackground(Void... voids) {
                ExecutorService executor = Executors.newFixedThreadPool(6);
                try {
                    List<Callable<Void>> tasks = new ArrayList<>();
                    for (final DnsCatalog.Branch branch : branches) {
                        tasks.add(() -> {
                            long ms = DnsCatalog.measure(branch);
                            results.put(branch.getKey(), ms);
                            runOnUiThread(() -> {
                                TextView view = latencyViews.get(branch.getKey());
                                if (view != null)
                                    view.setText(ms < 0
                                            ? getString(R.string.dns_unreachable)
                                            : getString(R.string.dns_ms, ms));
                            });
                            return null;
                        });
                    }
                    for (final DnsCatalog.Custom custom : customs) {
                        tasks.add(() -> {
                            long ms;
                            if ("doh".equals(custom.type))
                                ms = DnsCatalog.measureDoh(custom.value);
                            else if ("dot".equals(custom.type) || "doq".equals(custom.type)) {
                                DnsCatalog.Branch branch = new DnsCatalog.Branch(
                                        "Custom", custom.label, new String[]{}, new String[]{},
                                        DnsCatalog.hostOf(custom.value), null, null);
                                ms = DnsCatalog.measure(branch);
                            } else
                                ms = DnsCatalog.measure(new DnsCatalog.Branch(
                                        "Custom", custom.label,
                                        DnsCatalog.is4(custom.value)
                                                ? new String[]{custom.value} : new String[]{},
                                        new String[]{}, null, null, null));
                            results.put(custom.getKey(), ms);
                            return null;
                        });
                    }

                    List<Future<Void>> futures = executor.invokeAll(tasks);
                    for (Future<Void> future : futures)
                        try {
                            future.get();
                        } catch (Throwable ignored) {
                        }
                } catch (Throwable ex) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                } finally {
                    executor.shutdown();
                }
                return null;
            }

            @Override
            protected void onPostExecute(Void aVoid) {
                benchmarking = false;
                if (!isFinishing() && !isDestroyed())
                    tvBenchmark.setText(R.string.dns_benchmark_done);
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private String smartModeLabel(String mode) {
        if (SmartDnsEngine.MODE_SPEED.equals(mode))
            return getString(R.string.smartdns_mode_speed);
        if (SmartDnsEngine.MODE_SECURITY.equals(mode))
            return getString(R.string.smartdns_mode_security);
        if (SmartDnsEngine.MODE_PRIVACY.equals(mode))
            return getString(R.string.smartdns_mode_privacy);
        return getString(R.string.smartdns_mode_off);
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
}
