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
import androidx.appcompat.widget.SwitchCompat;
import androidx.preference.PreferenceManager;

public class ActivityNetwork extends AppCompatActivity {
    private static final String TAG = "NetGuard.NetworkUI";

    private LinearLayout content;
    private TextView tvStatus;
    private TextView tvUsage;
    private TextView tvAlwaysOn;

    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_scroll);

        getSupportActionBar().setTitle(R.string.nm_title);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        content = findViewById(R.id.llContent);
        prefs = PreferenceManager.getDefaultSharedPreferences(this);

        build();
        loadUsage();
    }

    @Override
    public boolean onSupportNavigateUp() {
        finish();
        return true;
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (tvAlwaysOn != null)
            tvAlwaysOn.setText(AlwaysOnVpn.describe(this));
    }

    private void build() {
        content.removeAllViews();
        prefs = PreferenceManager.getDefaultSharedPreferences(this);

        addText(getString(R.string.ao_title), false).setTextAppearance(
                this, android.R.style.TextAppearance_Medium);
        tvAlwaysOn = addText(AlwaysOnVpn.describe(this), true);
        addButton(getString(R.string.ao_settings), v -> {
            try {
                startActivity(AlwaysOnVpn.getSettingsIntent());
            } catch (Throwable ex) {
                Toast.makeText(this, R.string.ao_settings_unavailable, Toast.LENGTH_LONG).show();
            }
        });
        if (AlwaysOnVpn.needsLockdownPrompt(this))
            addText(getString(R.string.ao_lockdown_unsupported), true);
        else
            addText(getString(R.string.ao_note), true);
        addSpace();

        tvStatus = addText("", false);
        tvStatus.setTextAppearance(this, android.R.style.TextAppearance_Medium);

        tvUsage = addText("", true);

        addSpace();

        addValueRow(getString(R.string.nm_mode_label),
                NetworkProfile.modeName(this, prefs.getString(NetworkProfile.PREF_MODE, NetworkProfile.MODE_AUTO)),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        chooseMode();
                    }
                });

        addValueRow(getString(R.string.nm_cap_label),
                getString(R.string.nm_gb, NetworkProfile.getCapGb(this)),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        chooseCap();
                    }
                });

        addValueRow(getString(R.string.nm_cycle_label),
                Integer.toString(NetworkProfile.getCycleDay(this)),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        chooseCycle();
                    }
                });

        addValueRow(getString(R.string.nm_alerts_label),
                alertSummary(),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        chooseAlerts();
                    }
                });

        addValueRow(getString(R.string.nm_action_label),
                NetworkProfile.actionName(this,
                        prefs.getString(NetworkProfile.PREF_ACTION, NetworkProfile.ACTION_WARN)),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        chooseAction();
                    }
                });

        addSwitch(getString(R.string.nm_session_label),
                getString(R.string.nm_session_summary),
                NetworkProfile.PREF_SESSION_EXEMPT, false);

        addSwitch(getString(R.string.nm_hotspot_label),
                getString(R.string.nm_hotspot_summary),
                NetworkProfile.PREF_HOTSPOT_ALLOW, false);

        addSpace();

        addButton(getString(R.string.nm_hotspot_settings), new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent("android.settings.TETHER_SETTINGS"));
                } catch (Throwable ex) {
                    try {
                        startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
                    } catch (Throwable ex2) {
                        Toast.makeText(ActivityNetwork.this, ex2.toString(), Toast.LENGTH_LONG).show();
                    }
                }
            }
        });

        addText(getString(R.string.nm_profile_note), false);
        addText(getString(R.string.nm_ipv6_note), false);

        updateStatus();
    }

    private void chooseMode() {
        final String[] modes = {
                NetworkProfile.MODE_AUTO,
                NetworkProfile.MODE_UNLIMITED_5G,
                NetworkProfile.MODE_CAPPED_5G,
                NetworkProfile.MODE_METERED_4G
        };
        String[] names = {
                getString(R.string.nm_mode_auto),
                getString(R.string.nm_mode_unlimited),
                getString(R.string.nm_mode_capped),
                getString(R.string.nm_mode_metered)
        };

        String current = prefs.getString(NetworkProfile.PREF_MODE, NetworkProfile.MODE_AUTO);
        int checked = 0;
        for (int i = 0; i < modes.length; i++)
            if (modes[i].equals(current))
                checked = i;

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_mode_label)
                .setSingleChoiceItems(names, checked, (dialog, which) -> {
                    prefs.edit().putString(NetworkProfile.PREF_MODE, modes[which]).apply();
                    dialog.dismiss();
                    build();
                    loadUsage();
                    ServiceSinkhole.reload("network profile", this, false);
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void chooseCap() {
        final long[] presets = {100, 300, 500, 1000, 2000};
        final String[] names = {
                getString(R.string.nm_gb, 100),
                getString(R.string.nm_gb, 300),
                getString(R.string.nm_gb, 500),
                getString(R.string.nm_gb, 1000),
                getString(R.string.nm_gb, 2000)
        };

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_cap_title)
                .setItems(names, (dialog, which) -> {
                    NetworkProfile.setCapGb(this, presets[which]);
                    build();
                    loadUsage();
                    ServiceSinkhole.reload("network cap", this, false);
                })
                .setNeutralButton(R.string.nm_cap_custom, (dialog, which) -> customCap())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void customCap() {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        input.setText(Long.toString(NetworkProfile.getCapGb(this)));
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        input.setPadding(pad, pad, pad, pad);

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_cap_custom)
                .setView(input)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    try {
                        double gb = Double.parseDouble(input.getText().toString().trim());
                        if (gb <= 0)
                            return;
                        NetworkProfile.setCapGb(this, Math.round(gb));
                        build();
                        loadUsage();
                        ServiceSinkhole.reload("network cap", this, false);
                    } catch (Throwable ex) {
                        Toast.makeText(this, R.string.nm_cycle_invalid, Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void chooseCycle() {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setText(Integer.toString(NetworkProfile.getCycleDay(this)));
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        input.setPadding(pad, pad, pad, pad);

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_cycle_label)
                .setMessage(R.string.nm_cycle_clamped)
                .setView(input)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    try {
                        int day = Integer.parseInt(input.getText().toString().trim());
                        if (day < 1 || day > 31) {
                            Toast.makeText(this, R.string.nm_cycle_invalid, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        prefs.edit().putString(NetworkProfile.PREF_CYCLE_DAY,
                                Integer.toString(day)).apply();
                        build();
                        loadUsage();
                        ServiceSinkhole.reload("network cycle", this, false);
                    } catch (Throwable ex) {
                        Toast.makeText(this, R.string.nm_cycle_invalid, Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private String alertSummary() {
        StringBuilder sb = new StringBuilder();
        if (prefs.getBoolean("nm_alert_80", true))
            sb.append("80%");
        if (prefs.getBoolean("nm_alert_95", true))
            sb.append(sb.length() > 0 ? ", 95%" : "95%");
        if (prefs.getBoolean("nm_alert_100", true))
            sb.append(sb.length() > 0 ? ", 100%" : "100%");
        return (sb.length() == 0 ? "—" : sb.toString());
    }

    private void chooseAlerts() {
        final boolean[] checked = {
                prefs.getBoolean("nm_alert_80", true),
                prefs.getBoolean("nm_alert_95", true),
                prefs.getBoolean("nm_alert_100", true)
        };
        String[] names = {
                getString(R.string.nm_alert_80),
                getString(R.string.nm_alert_95),
                getString(R.string.nm_alert_100)
        };

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_alerts_title)
                .setMultiChoiceItems(names, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    prefs.edit()
                            .putBoolean("nm_alert_80", checked[0])
                            .putBoolean("nm_alert_95", checked[1])
                            .putBoolean("nm_alert_100", checked[2])
                            .apply();
                    build();
                    ServiceSinkhole.reload("network alerts", this, false);
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void chooseAction() {
        final String[] values = {
                NetworkProfile.ACTION_WARN,
                NetworkProfile.ACTION_THROTTLE,
                NetworkProfile.ACTION_METERED
        };
        String[] names = {
                getString(R.string.nm_action_warn),
                getString(R.string.nm_action_throttle),
                getString(R.string.nm_action_metered)
        };

        String current = prefs.getString(NetworkProfile.PREF_ACTION, NetworkProfile.ACTION_WARN);
        int checked = 0;
        for (int i = 0; i < values.length; i++)
            if (values[i].equals(current))
                checked = i;

        new AlertDialog.Builder(this)
                .setTitle(R.string.nm_action_label)
                .setSingleChoiceItems(names, checked, (dialog, which) -> {
                    prefs.edit().putString(NetworkProfile.PREF_ACTION, values[which]).apply();
                    dialog.dismiss();
                    build();
                    ServiceSinkhole.reload("network action", this, false);
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void updateStatus() {
        StringBuilder sb = new StringBuilder();
        if (!Util.isWifiActive(this) && NetworkProfile.is5G(this))
            sb.append(getString(R.string.nm_detect_5g));
        else if (!Util.isWifiActive(this))
            sb.append(getString(R.string.nm_detect_4g));
        else
            sb.append(getString(R.string.nm_detect_wifi));

        sb.append(" · ").append(getString(Util.isMeteredNetwork(this)
                ? R.string.nm_detect_metered : R.string.nm_detect_unmetered));
        sb.append("\n").append(getString(NetworkProfile.isTethering()
                ? R.string.nm_tether_on : R.string.nm_tether_off));

        tvStatus.setText(sb.toString());
    }

    private void loadUsage() {
        new AsyncTask<Void, Void, NetworkProfile.Status>() {
            @Override
            protected NetworkProfile.Status doInBackground(Void... voids) {
                try {
                    return NetworkProfile.getStatus(ActivityNetwork.this);
                } catch (Throwable ex) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    return null;
                }
            }

            @Override
            protected void onPostExecute(NetworkProfile.Status status) {
                if (isFinishing() || isDestroyed() || status == null)
                    return;
                if (status.cap > 0)
                    tvUsage.setText(getString(R.string.nm_usage_line,
                            DataPlan.formatBytes(status.used),
                            DataPlan.formatBytes(status.cap),
                            status.percent));
                else
                    tvUsage.setText(R.string.nm_no_cap);
                updateStatus();
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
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

    private void addSpace() {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(12 * getResources().getDisplayMetrics().density)));
        content.addView(view);
    }

    private void addValueRow(String title, String value, View.OnClickListener listener) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setBackgroundResource(android.R.drawable.list_selector_background);
        int pad = Math.round(8 * getResources().getDisplayMetrics().density);
        row.setPadding(0, pad, 0, pad);

        TextView tvTitle = new TextView(this);
        tvTitle.setText(title);
        tvTitle.setTextAppearance(this, android.R.style.TextAppearance_Medium);

        TextView tvValue = new TextView(this);
        tvValue.setText(value);
        tvValue.setTextAppearance(this, android.R.style.TextAppearance_Small);
        tvValue.setTextColor(getResources().getColor(R.color.colorGrayed));

        row.addView(tvTitle);
        row.addView(tvValue);
        row.setOnClickListener(listener);
        content.addView(row);
    }

    private void addSwitch(String title, String summary, final String key, boolean def) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, Math.round(8 * getResources().getDisplayMetrics().density),
                0, Math.round(8 * getResources().getDisplayMetrics().density));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        texts.setLayoutParams(lp);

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
            ServiceSinkhole.reload("network toggle", ActivityNetwork.this, false);
        });

        row.addView(texts);
        row.addView(toggle);
        content.addView(row);
    }

    private void addButton(String text, View.OnClickListener listener) {
        android.widget.Button button = new android.widget.Button(this);
        button.setText(text);
        button.setOnClickListener(listener);
        content.addView(button);
    }
}
