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

    Copyright 2015-2026 by Marcel Bokhorst (M66B)
    NetMoat modifications Copyright 2026 by NetMoat contributors
*/

import android.content.Context;
import android.util.Log;

/**
 * Compatibility stub for the upstream Play billing checks.
 *
 * NetMoat never talks to Play billing: there is no billing permission, no
 * billing service and no SKU anywhere in the app. Upstream features that were
 * sold as individual SKUs (log, filter, notifications, speed graph, theme)
 * are free in NetMoat, so every check returns true. Supporter plans live in
 * {@link License} / {@link ActivityPlans} and only unlock convenience extras
 * after beta; the security features are never gated here.
 */
public class IAB {
    private static final String TAG = "NetMoat.IAB";

    // Legacy upstream SKU names, kept only so existing call sites compile.
    public static final String SKU_LOG = "log";
    public static final String SKU_FILTER = "filter";
    public static final String SKU_NOTIFY = "notify";
    public static final String SKU_SPEED = "speed";
    public static final String SKU_THEME = "theme";
    public static final String SKU_PRO1 = "pro1";
    public static final String SKU_SUPPORT1 = "support1";
    public static final String SKU_SUPPORT2 = "support2";
    public static final String SKU_DONATION = "donation";

    public static boolean isPurchased(String sku, Context context) {
        return true;
    }

    public static boolean isPurchasedAny(Context context) {
        return true;
    }

    public static void setBought(String sku, Context context) {
        Log.i(TAG, "setBought ignored (no billing): " + sku);
    }
}
