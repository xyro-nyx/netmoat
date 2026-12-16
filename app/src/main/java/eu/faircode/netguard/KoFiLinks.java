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

/**
 * Ko-fi shop links for supporter plans (direct/F-Droid builds).
 *
 * Ko-fi is connected to the seller's PayPal account, so buyers can pay by
 * PayPal or card without the seller needing a Stripe account. After a
 * Ko-fi purchase the buyer emails their order address and receives a
 * signed offline license key (see tools/LicenseTool.java).
 *
 * Set KOFI_NAME to the real Ko-fi username. Optional per-plan product
 * links (ko-fi.com/s/...) can replace the generic shop URL.
 */
public class KoFiLinks {
    private static final String KOFI_NAME = "xyronyx";

    public static final String SHOP_URL = "https://ko-fi.com/" + KOFI_NAME + "/shop";
    public static final String DONATE_URL = "https://ko-fi.com/" + KOFI_NAME;

    // Per-plan product URLs (https://ko-fi.com/s/...). Empty = shop.
    public static final String LITE_URL = "https://ko-fi.com/s/a893225a62";
    public static final String BUDGET_URL = "https://ko-fi.com/s/ec23099822";
    public static final String PRO_URL = "https://ko-fi.com/s/e1678d759a";

    public static String urlFor(License.Tier tier) {
        String product = (tier == License.Tier.LITE ? LITE_URL
                : (tier == License.Tier.BUDGET ? BUDGET_URL : PRO_URL));
        return (product != null && !product.isEmpty() ? product : SHOP_URL);
    }

    public static boolean configured() {
        return !"YourKoFiName".equals(KOFI_NAME);
    }
}
