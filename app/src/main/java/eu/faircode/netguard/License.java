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
import android.content.SharedPreferences;
import android.util.Base64;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * Offline supporter licenses.
 *
 * Licenses are signed with an RSA key held by the project. The app only
 * contains the public key, so activation works without a server, an account,
 * Play services or any network call. The key is stored in preferences and
 * verified again on every read, so editing the preference is not enough.
 *
 * This is a GPLv3 app: the source can be rebuilt without these checks. The
 * license is a fair way to fund development, not DRM.
 */
public class License {
    private static final String TAG = "NetMoat.License";

    public static final String PRODUCT = "netmoat";
    public static final String PREF_LICENSE = "netmoat_license";
    public static final String PREF_TIER_GRANT = "netmoat_tier_grant";

    // Public half of the offline license key. The private key is kept outside
    // the repository and never shipped. See tools/LicenseTool.java.
    private static final String PUBLIC_KEY_B64 =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnStepA6GH31JLxY/6t/dOK9Jb5ptye4vhkeP0G/lamUdbkHyTBVrvkeWf7t+Rmh4BqyPLXiG78JWSMwePMGB6mPVyLtclcbWNl7csAbtIgKA4CRlb0Dp2T7kszJ7zAUxVSFFZgaasjSGzuG45swfqMrvhMJwqLeBgYZKvGXZo/ybnHtSH9ght03ulJlKdyK4pcMQBctKrbEUnsQW1d83ej0vdFJIUif3qHn99bhYq4GWr+w/IgK5M42RVZQilX5I6e6ASWKC3mTq9T0s+EGAUawQFbyk0GdT+2d/6smQK4HfGRaO8yMKe2MyLkdVRwpLVuo2WGIEtDgTor4og8SNbwIDAQAB";

    public enum Tier {
        FREE(0), LITE(1), BUDGET(2), PRO(3);

        public final int rank;

        Tier(int rank) {
            this.rank = rank;
        }
    }

    /** A parsed, signature checked license. */
    public static class Info {
        public final Tier tier;
        public final String email;
        public final String reference;
        public final long issued;

        Info(Tier tier, String email, String reference, long issued) {
            this.tier = tier;
            this.email = email;
            this.reference = reference;
            this.issued = issued;
        }
    }

    public static Tier getTier(Context context) {
        Tier signed = Tier.FREE;
        Info info = getInfo(context);
        if (info != null)
            signed = info.tier;
        Tier granted = Tier.FREE;
        try {
            String name = PreferenceManager.getDefaultSharedPreferences(context)
                    .getString(PREF_TIER_GRANT, null);
            if (name != null)
                granted = Tier.valueOf(name);
        } catch (Throwable ignored) {
        }
        return (granted.rank > signed.rank ? granted : signed);
    }

    public static Info getInfo(Context context) {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            Info info = parse(prefs.getString(PREF_LICENSE, null));
            if (info != null)
                return info;
            String name = prefs.getString(PREF_TIER_GRANT, null);
            if (name != null) {
                Tier tier = Tier.valueOf(name);
                if (tier != Tier.FREE)
                    return new Info(tier, null, "play-billing", 0);
            }
            return null;
        } catch (Throwable ex) {
            Log.w(TAG, "getInfo " + ex);
            return null;
        }
    }

    /**
     * Grants a tier from a verified store purchase (Google Play Billing).
     * The signed offline key still wins if it grants a higher tier.
     */
    public static void grantTier(Context context, Tier tier) {
        PreferenceManager.getDefaultSharedPreferences(context)
                .edit().putString(PREF_TIER_GRANT, tier.name()).apply();
    }

    public static boolean activate(Context context, String license) {
        Info info = parse(license);
        if (info == null || info.tier == Tier.FREE)
            return false;
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().putString(PREF_LICENSE, clean(license)).apply();
        return true;
    }

    public static void clear(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().remove(PREF_LICENSE).remove(PREF_TIER_GRANT).apply();
    }

    /**
     * Feature gates. During beta BuildConfig.PAYWALL is false, so everything is
     * free. When the paid plans go live, set PAYWALL to true: the same code
     * then unlocks extras per tier without touching the security features.
     */
    public static boolean feature(Context context, Tier required) {
        return !BuildConfig.PAYWALL || getTier(context).rank >= required.rank;
    }

    public static boolean isSupporter(Context context) {
        return getTier(context) != Tier.FREE;
    }

    public static Info parse(String license) {
        if (license == null)
            return null;
        String value = clean(license);
        if (value.isEmpty())
            return null;

        try {
            String[] parts = value.split("\\.");
            if (parts.length != 3 || !"NM1".equals(parts[0]))
                return null;

            byte[] payload = Base64.decode(parts[1],
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            byte[] signature = Base64.decode(parts[2],
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            byte[] publicKey = Base64.decode(PUBLIC_KEY_B64, Base64.DEFAULT);

            PublicKey key = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(publicKey));
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update(payload);
            if (!verifier.verify(signature))
                return null;

            String body = new String(payload, StandardCharsets.UTF_8);
            String product = null;
            String tierName = null;
            String email = null;
            String reference = null;
            long issued = 0;
            long expires = 0;
            for (String field : body.split(";")) {
                int index = field.indexOf('=');
                if (index <= 0)
                    continue;
                String name = field.substring(0, index);
                String value2 = field.substring(index + 1);
                if ("product".equals(name))
                    product = value2;
                else if ("tier".equals(name))
                    tierName = value2;
                else if ("email".equals(name))
                    email = value2;
                else if ("ref".equals(name))
                    reference = value2;
                else if ("issued".equals(name))
                    issued = parseLong(value2);
                else if ("expires".equals(name))
                    expires = parseLong(value2);
            }

            if (!PRODUCT.equals(product))
                return null;
            if (expires > 0 && System.currentTimeMillis() / 1000L > expires)
                return null;

            Tier tier;
            if ("lite".equals(tierName))
                tier = Tier.LITE;
            else if ("budget".equals(tierName))
                tier = Tier.BUDGET;
            else if ("pro".equals(tierName))
                tier = Tier.PRO;
            else
                return null;

            return new Info(tier, email, reference, issued);
        } catch (Throwable ex) {
            Log.w(TAG, "parse " + ex);
            return null;
        }
    }

    private static long parseLong(String value) {
        try {
            return Long.parseLong(value);
        } catch (Throwable ex) {
            return 0;
        }
    }

    private static String clean(String license) {
        return (license == null ? "" : license.replaceAll("\\s+", ""));
    }
}
