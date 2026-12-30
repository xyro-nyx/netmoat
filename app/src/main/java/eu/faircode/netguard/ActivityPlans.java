package eu.faircode.netguard;

/*
    This file is part of NetMoat.

    NetMoat is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetMoat is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetMoat.  If not, see <http://www.gnu.org/licenses/>.

    NetMoat modifications Copyright 2026 by NetMoat contributors
*/

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.preference.PreferenceManager;

/**
 * Plans and supporter licenses.
 *
 * The core firewall is free. Paid plans unlock convenience extras and let
 * people fund the project without ads, tracking or a Play services dependency.
 * Keys are signed offline and verified with {@link License}; no server involved.
 */
public class ActivityPlans extends AppCompatActivity {
    private static final String TAG = "NetMoat.Plans";
    private static final String CONTACT = "xyro-nyx@proton.me";
    private static final String SOURCE = "https://github.com/xyro-nyx/netmoat";

    private LinearLayout content;
    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_scroll);
        GlassHelper.apply(this);

        getSupportActionBar().setTitle(R.string.plans_title);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        content = findViewById(R.id.llContent);
        prefs = PreferenceManager.getDefaultSharedPreferences(this);
    }

    @Override
    protected void onResume() {
        super.onResume();
        build();
    }

    @Override
    public boolean onSupportNavigateUp() {
        finish();
        return true;
    }

    private void build() {
        content.removeAllViews();

        License.Info info = License.getInfo(this);
        License.Tier tier = (info == null ? License.Tier.FREE : info.tier);

        TextView status = addText(
                getString(R.string.plans_current, tierName(tier)), false);
        status.setTextAppearance(this, android.R.style.TextAppearance_Medium);

        if (info != null && info.email != null && !info.email.isEmpty())
            addText(info.email, true);

        addText(getString(R.string.plans_intro), true);
        addSpace();

        plan(R.string.plans_free, "$0", getString(R.string.plans_free_price),
                R.array.plans_free_features, tier, License.Tier.FREE);
        plan(R.string.plans_lite, "$2.99", getString(R.string.plans_one_time),
                R.array.plans_lite_features, tier, License.Tier.LITE);
        plan(R.string.plans_budget, "$5.99", getString(R.string.plans_one_time),
                R.array.plans_budget_features, tier, License.Tier.BUDGET);
        plan(R.string.plans_pro, "$9.99", getString(R.string.plans_one_time),
                R.array.plans_pro_features, tier, License.Tier.PRO);

        addButton(getString(R.string.plans_have_key), new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                enterKey();
            }
        });

        if (BuildConfig.PLAY_STORE_RELEASE)
            addButton(getString(R.string.plans_restore), new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    try {
                        Class<?> billing = Class.forName("eu.faircode.netguard.BillingManager");
                        billing.getMethod("restore", android.app.Activity.class)
                                .invoke(null, ActivityPlans.this);
                        content.postDelayed(() -> build(), 3000);
                    } catch (Throwable ex) {
                        Log.w(TAG, "restore " + ex);
                    }
                }
            });

        if (tier != License.Tier.FREE)
            addButton(getString(R.string.plans_remove_key), new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    License.clear(ActivityPlans.this);
                    Toast.makeText(ActivityPlans.this,
                            R.string.plans_key_removed, Toast.LENGTH_SHORT).show();
                    build();
                }
            });

        addSpace();
        addText(getString(R.string.plans_gpl, SOURCE), true);
    }

    private String tierName(License.Tier tier) {
        switch (tier) {
            case LITE:
                return getString(R.string.plans_lite);
            case BUDGET:
                return getString(R.string.plans_budget);
            case PRO:
                return getString(R.string.plans_pro);
            default:
                return getString(R.string.plans_free);
        }
    }

    private void plan(int titleRes, String price, String period,
                      int featuresRes, License.Tier current, License.Tier offered) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(0, Math.round(12 * getResources().getDisplayMetrics().density),
                0, Math.round(4 * getResources().getDisplayMetrics().density));

        TextView title = new TextView(this);
        title.setText(getString(titleRes));
        title.setTextAppearance(this, android.R.style.TextAppearance_Medium);
        card.addView(title);

        TextView priceView = new TextView(this);
        priceView.setText(price + "  ·  " + period);
        priceView.setTextAppearance(this, android.R.style.TextAppearance_Small);
        priceView.setTextColor(getResources().getColor(R.color.colorGrayed));
        card.addView(priceView);

        String[] features = getResources().getStringArray(featuresRes);
        for (String feature : features) {
            TextView line = new TextView(this);
            line.setText("•  " + feature);
            line.setTextAppearance(this, android.R.style.TextAppearance_Small);
            line.setPadding(0, Math.round(2 * getResources().getDisplayMetrics().density), 0, 0);
            card.addView(line);
        }

        if (offered != License.Tier.FREE) {
            final License.Tier target = offered;
            Button button;
            if (current.rank >= offered.rank) {
                button = addButtonTo(card, getString(R.string.plans_active), null);
                button.setEnabled(false);
            } else {
                button = addButtonTo(card, getString(R.string.plans_choose, getString(titleRes)),
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View view) {
                                buy(target);
                            }
                        });
            }
        }

        content.addView(card);

        View divider = new View(this);
        divider.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 1));
        divider.setBackgroundColor(getResources().getColor(R.color.colorGrayed));
        divider.setAlpha(0.25f);
        content.addView(divider);
    }

    private void buy(License.Tier tier) {
        // Google Play build: use Play Billing when available (reflective so
        // the libre build never links billing code). Falls back to email.
        if (BuildConfig.PLAY_STORE_RELEASE) {
            try {
                Class<?> billing = Class.forName("eu.faircode.netguard.BillingManager");
                Object result = billing.getMethod("startPurchase",
                        android.app.Activity.class, String.class)
                        .invoke(null, this, tier.name());
                if (Boolean.TRUE.equals(result)) {
                    content.postDelayed(this::build, 3000);
                    return;
                }
            } catch (Throwable ex) {
                Log.w(TAG, "Play billing unavailable, email fallback " + ex);
            }
        }
        buyWithPayPal(tier);
    }

    private void buyWithPayPal(final License.Tier tier) {
        final String name = tierName(tier);
        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.plans_paypal_title, name))
                .setMessage(getString(R.string.plans_paypal_body, name))
                .setPositiveButton(R.string.plans_paypal_pay, (dialog, which) -> {
                    // Store builds must not link external payment (Play/OEM policy) — email fallback
                    if (KoFiLinks.configured() && !BuildConfig.PLAY_STORE_RELEASE) {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW,
                                    Uri.parse(KoFiLinks.urlFor(tier))));
                        } catch (ActivityNotFoundException ex) {
                            Toast.makeText(this, CONTACT, Toast.LENGTH_LONG).show();
                        }
                    } else
                        sendPlanEmail(tier);
                })
                .setNeutralButton(R.string.plans_paypal_email, (dialog, which) -> {
                    Intent intent = new Intent(Intent.ACTION_SENDTO,
                            Uri.parse("mailto:" + Uri.encode(CONTACT)));
                    intent.putExtra(Intent.EXTRA_SUBJECT,
                            getString(R.string.plans_paypal_subject, name));
                    intent.putExtra(Intent.EXTRA_TEXT,
                            getString(R.string.plans_paypal_mailbody, name));
                    try {
                        startActivity(intent);
                    } catch (ActivityNotFoundException ex) {
                        Toast.makeText(this, CONTACT, Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void sendPlanEmail(License.Tier tier) {
        String name = tierName(tier);
        Intent intent = new Intent(Intent.ACTION_SENDTO,
                Uri.parse("mailto:" + Uri.encode(CONTACT)));
        intent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.plans_email_subject, name));
        intent.putExtra(Intent.EXTRA_TEXT, getString(R.string.plans_email_body, name));
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException ex) {
            Toast.makeText(this, CONTACT, Toast.LENGTH_LONG).show();
        }
    }

    private void enterKey() {
        final EditText input = new EditText(this);
        input.setHint(R.string.plans_key_hint);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMinLines(4);
        input.setMaxLines(8);
        input.setTextIsSelectable(true);

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, Math.round(8 * getResources().getDisplayMetrics().density), pad, 0);
        box.addView(input);

        new AlertDialog.Builder(this)
                .setTitle(R.string.plans_key_title)
                .setView(box)
                .setPositiveButton(R.string.plans_key_ok, (dialog, which) -> {
                    String key = input.getText().toString();
                    if (License.activate(ActivityPlans.this, key)) {
                        License.Info info = License.getInfo(ActivityPlans.this);
                        String name = (info == null
                                ? getString(R.string.plans_free)
                                : tierName(info.tier));
                        Toast.makeText(ActivityPlans.this,
                                getString(R.string.plans_key_active, name),
                                Toast.LENGTH_LONG).show();
                        build();
                    } else
                        Toast.makeText(ActivityPlans.this,
                                R.string.plans_key_invalid, Toast.LENGTH_LONG).show();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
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

    private void addButton(String text, View.OnClickListener listener) {
        addButtonTo(content, text, listener);
    }

    private Button addButtonTo(LinearLayout parent, String text, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        if (listener != null)
            button.setOnClickListener(listener);
        parent.addView(button);
        return button;
    }
}
