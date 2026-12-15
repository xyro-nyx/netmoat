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

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;

/**
 * Provider / branch DNS catalog with IPv4, IPv6, DoT, DoH and DoQ endpoints.
 * Applying a branch sets the VPN DNS servers (plain IP), so ad blocking,
 * family filtering and malware protection work with the built-in firewall.
 */
public class DnsCatalog {
    private static final String TAG = "NetGuard.Dns";

    public static final String PREF_PROVIDER = "dns_provider";
    public static final String PREF_BRANCH = "dns_branch";
    public static final String PREF_CUSTOM = "dns_custom";
    public static final String PREF_UPSTREAM_TYPE = "dns_upstream_type";
    public static final String PREF_UPSTREAM_VALUE = "dns_upstream_value";

    // Dummy resolvers: every DNS query is intercepted and routed to the local proxy
    public static final String UPSTREAM_DNS1 = "192.0.2.1";
    public static final String UPSTREAM_DNS2 = "192.0.2.2";

    public static class Branch {
        public final String provider;
        public final String name;
        public final String[] ip4;
        public final String[] ip6;
        public final String dot;
        public final String doh;
        public final String doq;

        public Branch(String provider, String name,
                      String[] ip4, String[] ip6,
                      String dot, String doh, String doq) {
            this.provider = provider;
            this.name = name;
            this.ip4 = (ip4 == null ? new String[0] : ip4);
            this.ip6 = (ip6 == null ? new String[0] : ip6);
            this.dot = dot;
            this.doh = doh;
            this.doq = doq;
        }

        public String getKey() {
            return provider + "/" + name;
        }

        public String detail() {
            StringBuilder sb = new StringBuilder();
            sb.append(provider).append(" · ").append(name);
            if (ip4.length > 0)
                sb.append("\nIPv4: ").append(join(ip4));
            if (ip6.length > 0)
                sb.append("\nIPv6: ").append(join(ip6));
            if (dot != null)
                sb.append("\nDoT: ").append(dot);
            if (doh != null)
                sb.append("\nDoH: ").append(doh);
            if (doq != null)
                sb.append("\nDoQ: ").append(doq);
            return sb.toString();
        }

        private static String join(String[] values) {
            StringBuilder sb = new StringBuilder();
            for (String value : values) {
                if (sb.length() > 0)
                    sb.append(" / ");
                sb.append(value);
            }
            return sb.toString();
        }
    }

    public static List<Branch> getBranches() {
        List<Branch> list = new ArrayList<>();

        list.add(new Branch("Cloudflare", "Standard (unfiltered)",
                new String[]{"1.1.1.1", "1.0.0.1"},
                new String[]{"2606:4700:4700::1111", "2606:4700:4700::1001"},
                "one.one.one.one", "https://cloudflare-dns.com/dns-query", null));
        list.add(new Branch("Cloudflare", "Security (malware & phishing)",
                new String[]{"1.1.1.2", "1.0.0.2"},
                new String[]{"2606:4700:4700::1112", "2606:4700:4700::1002"},
                "security.cloudflare-dns.com", "https://security.cloudflare-dns.com/dns-query", null));
        list.add(new Branch("Cloudflare", "Family safety (adult content)",
                new String[]{"1.1.1.3", "1.0.0.3"},
                new String[]{"2606:4700:4700::1113", "2606:4700:4700::1003"},
                "family.cloudflare-dns.com", "https://family.cloudflare-dns.com/dns-query", null));

        list.add(new Branch("AdGuard", "Unfiltered",
                new String[]{"94.140.14.140", "94.140.14.141"},
                new String[]{"2a10:50c0::1:ff", "2a10:50c0::2:ff"},
                "unfiltered.adguard-dns.com", "https://unfiltered.adguard-dns.com/dns-query",
                "quic://unfiltered.adguard-dns.com"));
        list.add(new Branch("AdGuard", "Ad blocking & security",
                new String[]{"94.140.14.14", "94.140.15.15"},
                new String[]{"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"},
                "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query",
                "quic://dns.adguard-dns.com"));
        list.add(new Branch("AdGuard", "Family protection",
                new String[]{"94.140.14.15", "94.140.15.16"},
                new String[]{"2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"},
                "family.adguard-dns.com", "https://family.adguard-dns.com/dns-query",
                "quic://family.adguard-dns.com"));

        list.add(new Branch("Control D", "Unfiltered",
                new String[]{"76.76.2.0", "76.76.10.0"},
                new String[]{"2606:1a40::", "2606:1a40:1::"},
                "p0.freedns.controld.com", "https://freedns.controld.com/p0", null));
        list.add(new Branch("Control D", "Malware protection",
                new String[]{"76.76.2.1", "76.76.10.1"},
                new String[]{"2606:1a40::1", "2606:1a40:1::1"},
                "p1.freedns.controld.com", "https://freedns.controld.com/p1", null));
        list.add(new Branch("Control D", "Ads, trackers & malware",
                new String[]{"76.76.2.2", "76.76.10.2"},
                new String[]{"2606:1a40::2", "2606:1a40:1::2"},
                "p2.freedns.controld.com", "https://freedns.controld.com/p2", null));
        list.add(new Branch("Control D", "Family friendly",
                new String[]{"76.76.2.3", "76.76.10.3"},
                new String[]{"2606:1a40::3", "2606:1a40:1::3"},
                "p3.freedns.controld.com", "https://freedns.controld.com/p3", null));

        list.add(new Branch("CleanBrowsing", "Security filter",
                new String[]{"185.228.168.9", "185.228.169.9"},
                new String[]{"2a0d:2a00:1::2", "2a0d:2a00:2::2"},
                "security-filter-dns.cleanbrowsing.org",
                "https://doh.cleanbrowsing.org/doh/security-filter/", null));
        list.add(new Branch("CleanBrowsing", "Adult filter",
                new String[]{"185.228.168.10", "185.228.169.11"},
                new String[]{"2a0d:2a00:1::1", "2a0d:2a00:2::1"},
                "adult-filter-dns.cleanbrowsing.org",
                "https://doh.cleanbrowsing.org/doh/adult-filter/", null));
        list.add(new Branch("CleanBrowsing", "Family filter",
                new String[]{"185.228.168.168", "185.228.169.168"},
                new String[]{"2a0d:2a00:1::", "2a0d:2a00:2::"},
                "family-filter-dns.cleanbrowsing.org",
                "https://doh.cleanbrowsing.org/doh/family-filter/", null));

        list.add(new Branch("OpenDNS", "Standard home",
                new String[]{"208.67.222.222", "208.67.220.220"},
                new String[]{"2620:119:35::35", "2620:119:53::53"},
                null, "https://doh.opendns.com/dns-query", null));
        list.add(new Branch("OpenDNS", "Family Shield",
                new String[]{"208.67.222.123", "208.67.220.123"},
                new String[]{"2620:119:35::123", "2620:119:53::123"},
                null, "https://doh.familyshield.opendns.com/dns-query", null));

        list.add(new Branch("Quad9", "Recommended security",
                new String[]{"9.9.9.9", "149.112.112.112"},
                new String[]{"2620:fe::fe", "2620:fe::9"},
                "dns.quad9.net", "https://dns.quad9.net/dns-query", null));
        list.add(new Branch("Quad9", "Unfiltered",
                new String[]{"9.9.9.10", "149.112.112.10"},
                new String[]{"2620:fe::10", "2620:fe::fe:10"},
                "dns10.quad9.net", "https://dns10.quad9.net/dns-query", null));

        list.add(new Branch("Google", "Public DNS",
                new String[]{"8.8.8.8", "8.8.4.4"},
                new String[]{"2001:4860:4860::8888", "2001:4860:4860::8844"},
                "dns.google", "https://dns.google/dns-query", null));

        list.add(new Branch("NextDNS", "Custom profile",
                new String[]{}, new String[]{},
                "dns.nextdns.io", "https://dns.nextdns.io", null));

        return list;
    }

    public static void apply(Context context, Branch branch) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString(PREF_PROVIDER, branch.provider);
        editor.putString(PREF_BRANCH, branch.name);

        String dns1 = (branch.ip4.length > 0 ? branch.ip4[0] : null);
        String dns2 = (branch.ip4.length > 1 ? branch.ip4[1] : null);
        if (dns1 == null && branch.ip6.length > 0)
            dns1 = branch.ip6[0];
        if (dns2 == null && branch.ip6.length > 1)
            dns2 = branch.ip6[1];

        if (dns1 == null) {
            // Branch without plain IPs (e.g. NextDNS): use its encrypted endpoint
            String type = null;
            String value = null;
            if (branch.doh != null) {
                type = "doh";
                value = branch.doh;
            } else if (branch.dot != null) {
                type = "dot";
                value = branch.dot;
            } else if (branch.doq != null) {
                type = "doq";
                value = branch.doq;
            }
            if (type != null) {
                editor.apply();
                applyUpstream(context, branch.provider, branch.name, type, value);
                return;
            }
        }

        // Plain resolver: drop any encrypted upstream
        editor.remove(PREF_UPSTREAM_TYPE);
        editor.remove(PREF_UPSTREAM_VALUE);
        editor.putString("dns", dns1);
        editor.putString("dns2", dns2);
        editor.apply();

        ServiceSinkhole.reload("dns branch", context, false);
    }

    public static void applyUpstream(Context context, String provider, String label,
                                     String type, String value) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit()
                .putString(PREF_PROVIDER, provider)
                .putString(PREF_BRANCH, label)
                .putString("dns", UPSTREAM_DNS1)
                .putString("dns2", UPSTREAM_DNS2)
                .putString(PREF_UPSTREAM_TYPE, type)
                .putString(PREF_UPSTREAM_VALUE, value)
                .apply();
        ServiceSinkhole.reload("dns upstream", context, false);
    }

    public static boolean hasUpstream(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String type = prefs.getString(PREF_UPSTREAM_TYPE, null);
        return (type != null && type.length() > 0);
    }

    public static void clear(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit()
                .remove("dns")
                .remove("dns2")
                .remove(PREF_UPSTREAM_TYPE)
                .remove(PREF_UPSTREAM_VALUE)
                .putString(PREF_PROVIDER, "")
                .putString(PREF_BRANCH, "")
                .apply();
        ServiceSinkhole.reload("dns clear", context, false);
    }

    public static String getActive(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String provider = prefs.getString(PREF_PROVIDER, "");
        String branch = prefs.getString(PREF_BRANCH, "");
        if (provider == null || provider.length() == 0)
            return null;
        String type = prefs.getString(PREF_UPSTREAM_TYPE, null);
        if (type != null && type.length() > 0)
            return provider + " · " + branch + " (" + type.toUpperCase(Locale.getDefault()) + ")";
        return provider + " · " + branch;
    }

    /** Measures a resolver: UDP DNS query for IPv4 endpoints, TCP/TLS connect otherwise. */
    public static long measure(Branch branch) {
        try {
            if (branch.ip4.length > 0)
                return measureUdp(branch.ip4[0]);
            if (branch.ip6.length > 0)
                return measureUdp(branch.ip6[0]);

            String host;
            int port;
            if (branch.dot != null) {
                host = branch.dot;
                port = 853;
            } else if (branch.doh != null) {
                host = branch.doh;
                port = 443;
            } else if (branch.doq != null) {
                host = branch.doq;
                port = 443;
            } else
                return -1;

            host = hostOf(host);

            long start = System.nanoTime();
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(host, port), 1500);
            } finally {
                try {
                    socket.close();
                } catch (Throwable ignored) {
                }
            }
            return (System.nanoTime() - start) / 1000000L;
        } catch (Throwable ex) {
            return -1;
        }
    }

    public static String hostOf(String endpoint) {
        if (endpoint == null)
            return null;
        String host = endpoint;
        if (host.contains("://"))
            host = host.substring(host.indexOf("://") + 3);
        int slash = host.indexOf('/');
        if (slash >= 0)
            host = host.substring(0, slash);
        if (host.startsWith("[")) {
            int end = host.indexOf(']');
            if (end > 0)
                host = host.substring(1, end);
        } else {
            int colon = host.indexOf(':');
            if (colon > 0)
                host = host.substring(0, colon);
        }
        return host;
    }

    private static long measureUdp(String server) {
        DatagramSocket socket = null;
        try {
            byte[] query = buildQuery("example.com");
            socket = new DatagramSocket();
            socket.setSoTimeout(1500);
            InetAddress address = InetAddress.getByName(server);
            DatagramPacket packet = new DatagramPacket(query, query.length, address, 53);

            long start = System.nanoTime();
            socket.send(packet);

            byte[] buffer = new byte[512];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            return (System.nanoTime() - start) / 1000000L;
        } catch (Throwable ex) {
            return -1;
        } finally {
            if (socket != null)
                try {
                    socket.close();
                } catch (Throwable ignored) {
                }
        }
    }

    /** DoH timing for custom endpoints. */
    public static long measureDoh(String url) {
        HttpsURLConnection connection = null;
        try {
            byte[] query = buildQuery("example.com");
            connection = (HttpsURLConnection) new URL(url).openConnection();
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/dns-message");
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(2000);
            connection.setDoOutput(true);

            long start = System.nanoTime();
            OutputStream out = connection.getOutputStream();
            out.write(query);
            out.flush();
            out.close();
            InputStream in = connection.getInputStream();
            in.read(new byte[64]);
            in.close();
            return (System.nanoTime() - start) / 1000000L;
        } catch (Throwable ex) {
            return -1;
        } finally {
            if (connection != null)
                connection.disconnect();
        }
    }

    private static byte[] buildQuery(String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12);
        out.write(0x34); // id
        out.write(0x01); // recursion desired
        out.write(0x00);
        out.write(0x00);
        out.write(0x01);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        for (String part : domain.split("\\.")) {
            byte[] bytes = part.getBytes();
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0);
        out.write(0);
        out.write(1); // A
        out.write(0);
        out.write(1); // IN
        return out.toByteArray();
    }

    // ---- Custom resolvers ----

    public static class Custom {
        public String label;
        public String type; // ip4, ip6, doh, dot, doq
        public String value;

        public String getKey() {
            return "custom/" + label;
        }

        public String detail() {
            return label + "\n" + type.toUpperCase(Locale.getDefault()) + ": " + value;
        }
    }

    public static List<Custom> getCustom(Context context) {
        List<Custom> list = new ArrayList<>();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String raw = prefs.getString(PREF_CUSTOM, "");
        if (raw == null)
            return list;
        for (String line : raw.split("\n")) {
            String[] parts = line.split("\\|");
            if (parts.length != 3)
                continue;
            Custom custom = new Custom();
            custom.label = parts[0];
            custom.type = parts[1];
            custom.value = parts[2];
            list.add(custom);
        }
        return list;
    }

    public static void addCustom(Context context, String label, String type, String value) {
        List<Custom> list = getCustom(context);
        Custom custom = new Custom();
        custom.label = label;
        custom.type = type;
        custom.value = value;
        list.add(custom);
        saveCustom(context, list);
    }

    public static void removeCustom(Context context, Custom item) {
        List<Custom> list = getCustom(context);
        for (int i = list.size() - 1; i >= 0; i--)
            if (list.get(i).getKey().equals(item.getKey()))
                list.remove(i);
        saveCustom(context, list);
    }

    private static void saveCustom(Context context, List<Custom> list) {
        StringBuilder sb = new StringBuilder();
        for (Custom item : list) {
            if (sb.length() > 0)
                sb.append("\n");
            sb.append(item.label).append("|").append(item.type).append("|").append(item.value);
        }
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().putString(PREF_CUSTOM, sb.toString()).apply();
    }

    public static void applyCustom(Context context, Custom custom) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString(PREF_PROVIDER, "Custom");
        editor.putString(PREF_BRANCH, custom.label);

        if ("ip4".equals(custom.type) || "ip6".equals(custom.type)) {
            editor.remove(PREF_UPSTREAM_TYPE);
            editor.remove(PREF_UPSTREAM_VALUE);
            editor.putString("dns", custom.value);
            editor.putString("dns2", null);
            editor.apply();
            ServiceSinkhole.reload("dns custom", context, false);
        } else {
            // Encrypted endpoint: all DNS is routed to the local DoH/DoT proxy
            editor.apply();
            applyUpstream(context, "Custom", custom.label, custom.type, custom.value);
        }
    }

    public static boolean isValidIp(String value) {
        try {
            InetAddress address = InetAddress.getByName(value);
            return (address.isLoopbackAddress() || address.isAnyLocalAddress()
                    ? false
                    : true);
        } catch (Throwable ex) {
            return false;
        }
    }

    public static boolean is4(String value) {
        try {
            return (InetAddress.getByName(value) instanceof Inet4Address);
        } catch (Throwable ex) {
            return false;
        }
    }

    public static String describe(Context context) {
        String active = getActive(context);
        return (active == null ? context.getString(R.string.dns_default) : active);
    }
}
