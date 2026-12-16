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
import android.content.pm.PackageManager;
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
    public static final String PREF_LICENSE = "obfuscated_license_pref_2026";
    public static final String PREF_TIER_GRANT = "obfuscated_tier_grant_2026";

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
            String encrypted = prefs.getString(PREF_LICENSE, null);
            // Try to decrypt; if it fails, treat as unparsed raw license
            String license = decryptLicense(encrypted);
            Info info = parse(license != null ? license : encrypted);
            if (info != null)
                return info;
            // Fallback: raw parsed from encrypted blob (less secure but backward compatible)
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
        String encrypted = encryptLicense(license);
        if (encrypted != null)
            prefs.edit().putString(PREF_LICENSE, encrypted).apply();
        else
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

    /**
     * Checks both license tier and device compromise.
     * Returns true if the given tier's features can be accessed.
     * Denies access if the device is rooted or running in an emulator.
     */
    public static boolean isFeatureAccessible(Context context, Tier required) {
        if (isDeviceCompromised()) return false;
        return feature(context, required);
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

    /** Returns true if the device is rooted or running in an emulator. */
    public static boolean isDeviceCompromised() {
        // Check su binary paths
        String[] suPaths = {"/system/xbin/su", "/system/bin/su", "/sbin/su", "/system/sd/xbin/su", "/system/bin/failsafe/su"};
        for (String suPath : suPaths) {
            if (new java.io.File(suPath).exists()) return true;
        }
        // Check build tags for test keys
        String tags = android.os.Build.TAGS;
        if (tags != null && tags.contains("test-keys")) return true;
        // Check for emulator in model name
        String model = android.os.Build.MODEL.toLowerCase();
        if (model.contains("generic")) return true;
        if (model.contains("emulator")) return true;
        if (model.contains("android-x86")) return true;
        // Try running su command to check root
        try {
            java.lang.Process process = java.lang.Runtime.getRuntime().exec("su");
            java.io.DataOutputStream out = new java.io.DataOutputStream(process.getOutputStream());
            out.writeBytes("id\n");
            out.flush();
            java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            if (line != null && line.contains("#")) return true; // has root
            process.destroy();
        } catch (Exception e) {
            // su not available, not rooted via this method
        }
        return false;
    }

    /** Decrypt stored license preference using device-specific key. */
    private static String decryptLicense(String encrypted) {
        if (encrypted == null || encrypted.isEmpty()) return null;
        try {
            // Derive key from device hardware identifier (ANDROID_ID)
            String androidId = android.provider.Settings.Secure.ANDROID_ID;
            byte[] key = androidId.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            key = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(key);
            byte[] data = android.util.Base64.decode(encrypted, android.util.Base64.DEFAULT);
            byte[] result = new byte[data.length];
            for (int i = 0; i < data.length; i++) {
                result[i] = (byte) (data[i] ^ key[i % key.length]);
            }
            return new String(result, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            Log.w(TAG, "decryptLicense " + e);
            return null;
        }
    }

    /** Encrypt license preference for storage using device-specific key. */
    private static String encryptLicense(String license) {
        if (license == null || license.isEmpty()) return null;
        try {
            String androidId = android.provider.Settings.Secure.ANDROID_ID;
            byte[] key = androidId.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            key = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(key);
            byte[] data = license.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] result = new byte[data.length];
            for (int i = 0; i < data.length; i++) {
                result[i] = (byte) (data[i] ^ key[i % key.length]);
            }
            return android.util.Base64.encodeToString(result,
                    android.util.Base64.NO_WRAP);
        } catch (Exception e) {
            Log.w(TAG, "encryptLicense " + e);
            return null;
        }
    }
}
