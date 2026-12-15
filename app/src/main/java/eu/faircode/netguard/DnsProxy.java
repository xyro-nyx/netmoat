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

import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Local DNS proxy for encrypted upstream resolvers (DoH/DoT).
 *
 * ServiceSinkhole redirects all tunnel DNS to this proxy on 127.0.0.1:15353,
 * which forwards queries to the configured endpoint over protected sockets.
 *
 * The upstream hostname is resolved with a bootstrap resolver (protected UDP
 * to literal resolver IPs) and NEVER with the system resolver: the system
 * resolver itself queries the VPN DNS, which is redirected back into this
 * proxy, which would recurse until the thread pool stalls.
 */
public class DnsProxy {
    private static final String TAG = "NetGuard.DnsProxy";

    public static final String HOST = "127.0.0.1";
    public static final int PORT = 15353;

    private static final int TIMEOUT = 5000;
    private static final int UDP_TIMEOUT = 3000;
    private static final int MAX_MSG = 4096;
    private static final int POOL_MAX = 4;
    private static final long CACHE_TTL = 10 * 60 * 1000L;
    private static final String[] BOOTSTRAP = {"1.1.1.1", "8.8.8.8", "9.9.9.9"};

    private static volatile boolean running = false;

    private final VpnService vpn;
    private final Random random = new Random();
    private DatagramSocket udp = null;
    private ServerSocket tcp = null;
    private Thread udpThread = null;
    private Thread tcpThread = null;
    private ExecutorService pool = null;

    // Keep-alive upstream connections per endpoint key
    private final Object poolLock = new Object();
    private final Map<String, ArrayDeque<Socket>> pools = new HashMap<>();

    // Bootstrap resolution cache (never the system resolver, see class comment)
    private final Object resLock = new Object();
    private final Map<String, Resolution> resolutions = new HashMap<>();

    private static class Resolution {
        final InetAddress[] addrs;
        final long until;

        Resolution(InetAddress[] addrs, long until) {
            this.addrs = addrs;
            this.until = until;
        }
    }

    public DnsProxy(VpnService vpn) {
        this.vpn = vpn;
    }

    public static boolean isRunning() {
        return running;
    }

    public synchronized void start() {
        if (running)
            return;
        try {
            udp = new DatagramSocket(new InetSocketAddress(HOST, PORT));
            udp.setSoTimeout(1000);
        } catch (Throwable ex) {
            Log.e(TAG, "DNS proxy UDP bind failed " + ex);
            udp = null;
            return;
        }
        try {
            tcp = new ServerSocket();
            tcp.setReuseAddress(true);
            tcp.bind(new InetSocketAddress(HOST, PORT));
        } catch (Throwable ex) {
            Log.e(TAG, "DNS proxy TCP bind failed " + ex);
            try {
                udp.close();
            } catch (Throwable ignored) {
            }
            udp = null;
            tcp = null;
            return;
        }

        pool = Executors.newFixedThreadPool(8);
        running = true;
        udpThread = new Thread(new Runnable() {
            @Override
            public void run() {
                udpLoop();
            }
        }, "dns-proxy-udp");
        udpThread.start();
        tcpThread = new Thread(new Runnable() {
            @Override
            public void run() {
                tcpLoop();
            }
        }, "dns-proxy-tcp");
        tcpThread.start();
        Log.i(TAG, "DNS proxy listening on " + HOST + ":" + PORT);
    }

    public synchronized void stop() {
        running = false;
        if (udp != null) {
            try {
                udp.close();
            } catch (Throwable ignored) {
            }
            udp = null;
        }
        if (tcp != null) {
            try {
                tcp.close();
            } catch (Throwable ignored) {
            }
            tcp = null;
        }
        if (udpThread != null) {
            udpThread.interrupt();
            udpThread = null;
        }
        if (tcpThread != null) {
            tcpThread.interrupt();
            tcpThread = null;
        }
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
        synchronized (poolLock) {
            for (ArrayDeque<Socket> queue : pools.values())
                for (Socket socket : queue)
                    closeQuietly(socket);
            pools.clear();
        }
        Log.i(TAG, "DNS proxy stopped");
    }

    private void udpLoop() {
        byte[] buffer = new byte[8192];
        while (running) {
            try {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                udp.receive(packet);
                final byte[] query = Arrays.copyOf(packet.getData(), packet.getLength());
                final InetSocketAddress from = new InetSocketAddress(
                        packet.getAddress(), packet.getPort());
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        handleUdp(query, from);
                    }
                });
            } catch (SocketTimeoutException ignored) {
            } catch (Throwable ex) {
                if (running)
                    Log.w(TAG, "DNS proxy UDP " + ex);
            }
        }
    }

    private void handleUdp(byte[] query, InetSocketAddress from) {
        try {
            byte[] response = forward(query);
            DatagramSocket socket = udp;
            if (response != null && socket != null && !socket.isClosed())
                socket.send(new DatagramPacket(response, response.length, from));
        } catch (Throwable ex) {
            Log.w(TAG, "DNS proxy UDP reply " + ex);
        }
    }

    private void tcpLoop() {
        while (running) {
            try {
                final Socket client = tcp.accept();
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        handleTcp(client);
                    }
                });
            } catch (Throwable ex) {
                if (running)
                    Log.w(TAG, "DNS proxy TCP accept " + ex);
            }
        }
    }

    private void handleTcp(Socket client) {
        try {
            client.setSoTimeout(TIMEOUT);
            DataInputStream in = new DataInputStream(client.getInputStream());
            int len = in.readUnsignedShort();
            if (len == 0 || len > MAX_MSG)
                return;
            byte[] query = new byte[len];
            in.readFully(query);
            byte[] response = forward(query);
            if (response != null && response.length <= MAX_MSG) {
                OutputStream out = client.getOutputStream();
                out.write(new byte[]{(byte) (response.length >> 8), (byte) response.length});
                out.write(response);
                out.flush();
            }
        } catch (Throwable ex) {
            Log.w(TAG, "DNS proxy TCP " + ex);
        } finally {
            try {
                client.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private byte[] forward(byte[] query) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(vpn);
        String type = prefs.getString("dns_upstream_type", null);
        String value = prefs.getString("dns_upstream_value", null);
        if (type != null && value != null && value.length() > 0) {
            String upHost = upstreamHost(type, value);

            // Loop guard: never send queries for the upstream host back upstream,
            // answer them from the bootstrap cache (or SERVFAIL)
            String qname = queryName(query);
            if (upHost != null && qname != null && qname.equalsIgnoreCase(upHost)) {
                byte[] answer = answerFromCache(query);
                return (answer != null ? answer : buildServfail(query));
            }

            try {
                byte[] response;
                if ("doh".equals(type))
                    response = doh(value, query);
                else if ("dot".equals(type))
                    response = dot(value, query);
                else if ("doq".equals(type))
                    response = dot(value, query); // QUIC unsupported: DoT on the same host
                else
                    response = plain(value, query);
                if (response != null)
                    return response;
                Log.w(TAG, "DNS upstream " + type + "=" + value + " no response");
            } catch (Throwable ex) {
                Log.w(TAG, "DNS upstream " + type + "=" + value + " failed " + ex);
            }
        }

        // Plain fallback to the system resolvers (literal IPs: no resolution needed)
        List<String> sysDns = Util.getDefaultDNS(vpn);
        if (sysDns != null)
            for (String server : sysDns)
                try {
                    byte[] response = plain(server, query);
                    if (response != null)
                        return response;
                } catch (Throwable ignored) {
                }

        return buildServfail(query);
    }

    // ---- upstream connection handling (keep-alive pools) ----

    private byte[] doh(String url, byte[] query) throws IOException {
        String key = "doh:" + url;
        Socket socket = borrow(key);
        try {
            if (socket == null)
                socket = connectDoh(url);
            return exchangeDoh(socket, url, query);
        } catch (IOException ex) {
            closeQuietly(socket);
            socket = connectDoh(url);
            try {
                return exchangeDoh(socket, url, query);
            } catch (IOException ex2) {
                closeQuietly(socket);
                socket = null;
                throw ex2;
            }
        } finally {
            giveBack(key, socket);
        }
    }

    private Socket connectDoh(String url) throws IOException {
        URL u = new URL(url);
        String host = u.getHost();
        if (host == null || host.length() == 0)
            throw new IOException("Invalid DoH URL " + url);
        int port = (u.getPort() > 0 ? u.getPort() : 443);
        boolean secure = !"http".equalsIgnoreCase(u.getProtocol());

        Socket raw = connectResolved(host, port);
        if (!secure)
            return raw;
        try {
            return tls(raw, host, port);
        } catch (Throwable ex) {
            closeQuietly(raw);
            throw new IOException("DoH TLS " + host + ": " + ex);
        }
    }

    private byte[] exchangeDoh(Socket socket, String url, byte[] query) throws IOException {
        URL u = new URL(url);
        String host = u.getHost();
        String path = (u.getFile().length() == 0 ? "/" : u.getFile());

        OutputStream out = socket.getOutputStream();
        StringBuilder headers = new StringBuilder();
        headers.append("POST ").append(path).append(" HTTP/1.1\r\n");
        headers.append("Host: ").append(host).append("\r\n");
        headers.append("Content-Type: application/dns-message\r\n");
        headers.append("Accept: application/dns-message\r\n");
        headers.append("Content-Length: ").append(query.length).append("\r\n");
        headers.append("\r\n");
        out.write(headers.toString().getBytes("ISO-8859-1"));
        out.write(query);
        out.flush();

        InputStream in = socket.getInputStream();
        String status = readLine(in);
        if (status == null)
            throw new IOException("DoH empty response");
        int code = 0;
        try {
            String[] parts = status.split(" ");
            code = Integer.parseInt(parts[1]);
        } catch (Throwable ignored) {
        }
        if (code != 200)
            throw new IOException("DoH HTTP " + status);

        int contentLength = -1;
        boolean chunked = false;
        boolean close = status.indexOf("HTTP/1.0") >= 0;
        String header;
        while ((header = readLine(in)) != null && header.length() > 0) {
            String lower = header.toLowerCase();
            if (lower.startsWith("content-length:"))
                try {
                    contentLength = Integer.parseInt(header.substring(header.indexOf(':') + 1).trim());
                } catch (Throwable ignored) {
                }
            else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked"))
                chunked = true;
            else if (lower.startsWith("connection:") && lower.contains("close"))
                close = true;
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (chunked)
            readChunked(in, body);
        else if (contentLength >= 0) {
            byte[] buf = new byte[1024];
            int left = contentLength;
            while (left > 0) {
                int read = in.read(buf, 0, Math.min(buf.length, left));
                if (read < 0)
                    break;
                body.write(buf, 0, read);
                left -= read;
            }
        } else {
            byte[] buf = new byte[1024];
            int read;
            while ((read = in.read(buf)) >= 0)
                body.write(buf, 0, read);
            close = true; // EOF-delimited body: connection is spent
        }

        if (close)
            closeQuietly(socket); // giveBack() sees the closed socket and drops it

        byte[] result = body.toByteArray();
        if (result.length < 12)
            throw new IOException("DoH body too short " + result.length);
        return result;
    }

    private byte[] dot(String endpoint, byte[] query) throws IOException {
        String server = hostPart(endpoint);
        int port = dotPort(endpoint);
        String key = "dot:" + server + ":" + port;
        Socket socket = borrow(key);
        try {
            if (socket == null)
                socket = connectDot(server, port);
            return exchangeDot(socket, query);
        } catch (IOException ex) {
            closeQuietly(socket);
            socket = connectDot(server, port);
            try {
                return exchangeDot(socket, query);
            } catch (IOException ex2) {
                closeQuietly(socket);
                socket = null;
                throw ex2;
            }
        } finally {
            giveBack(key, socket);
        }
    }

    private Socket connectDot(String host, int port) throws IOException {
        Socket raw = connectResolved(host, port);
        try {
            return tls(raw, host, port);
        } catch (Throwable ex) {
            closeQuietly(raw);
            throw new IOException("DoT " + host + ": " + ex);
        }
    }

    private byte[] exchangeDot(Socket socket, byte[] query) throws IOException {
        OutputStream out = socket.getOutputStream();
        out.write(new byte[]{(byte) (query.length >> 8), (byte) query.length});
        out.write(query);
        out.flush();

        DataInputStream in = new DataInputStream(socket.getInputStream());
        int len = in.readUnsignedShort();
        if (len == 0 || len > MAX_MSG)
            throw new IOException("DoT bad length " + len);
        byte[] response = new byte[len];
        in.readFully(response);
        return response;
    }

    private byte[] plain(String endpoint, byte[] query) throws IOException {
        String server = endpoint;
        int scheme = server.indexOf("://");
        if (scheme >= 0)
            server = server.substring(scheme + 3);
        int slash = server.indexOf('/');
        if (slash >= 0)
            server = server.substring(0, slash);
        int port = 53;
        int colon = server.lastIndexOf(':');
        if (colon > 0 && server.indexOf(':') == colon)
            try {
                port = Integer.parseInt(server.substring(colon + 1));
                server = server.substring(0, colon);
            } catch (Throwable ignored) {
            }

        InetAddress[] addrs = resolveUpstream(server);
        IOException last = null;
        for (InetAddress addr : addrs) {
            DatagramSocket socket = new DatagramSocket();
            try {
                if (!vpn.protect(socket))
                    Log.w(TAG, "DNS proxy protect failed");
                socket.setSoTimeout(UDP_TIMEOUT);
                socket.send(new DatagramPacket(query, query.length, addr, port));
                byte[] buffer = new byte[8192];
                DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
                socket.receive(reply);
                return Arrays.copyOf(reply.getData(), reply.getLength());
            } catch (IOException ex) {
                last = ex;
            } finally {
                try {
                    socket.close();
                } catch (Throwable ignored) {
                }
            }
        }
        throw (last != null ? last : new IOException("plain failed " + server));
    }

    private Socket connectResolved(String host, int port) throws IOException {
        InetAddress[] addrs = resolveUpstream(host);
        IOException last = null;
        for (InetAddress addr : addrs) {
            Socket raw = new Socket();
            try {
                if (!vpn.protect(raw))
                    Log.w(TAG, "DNS proxy protect failed");
                raw.connect(new InetSocketAddress(addr, port), TIMEOUT);
                raw.setSoTimeout(TIMEOUT);
                return raw;
            } catch (IOException ex) {
                last = ex;
                closeQuietly(raw);
            }
        }
        throw (last != null ? last : new IOException("connect failed " + host));
    }

    private Socket tls(Socket raw, String host, int port) throws IOException {
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) factory.createSocket(raw, host, port, true);
        ssl.setSoTimeout(TIMEOUT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
        }
        try {
            ssl.startHandshake();
            return ssl;
        } catch (IOException ex) {
            closeQuietly(ssl);
            throw ex;
        }
    }

    // ---- keep-alive socket pools ----

    private Socket borrow(String key) {
        synchronized (poolLock) {
            ArrayDeque<Socket> queue = pools.get(key);
            if (queue != null) {
                Socket socket = queue.poll();
                if (socket != null) {
                    if (!socket.isClosed() && socket.isConnected())
                        return socket;
                    closeQuietly(socket);
                }
            }
        }
        return null;
    }

    private void giveBack(String key, Socket socket) {
        if (socket == null)
            return;
        if (socket.isClosed() || !socket.isConnected()) {
            closeQuietly(socket);
            return;
        }
        synchronized (poolLock) {
            ArrayDeque<Socket> queue = pools.get(key);
            if (queue == null) {
                queue = new ArrayDeque<>();
                pools.put(key, queue);
            }
            if (queue.size() < POOL_MAX) {
                queue.add(socket);
                return;
            }
        }
        closeQuietly(socket);
    }

    private void closeQuietly(Socket socket) {
        if (socket != null)
            try {
                socket.close();
            } catch (Throwable ignored) {
            }
    }

    // ---- bootstrap resolution (never the system resolver) ----

    private InetAddress[] resolveUpstream(String host) throws IOException {
        if (host == null || host.length() == 0)
            throw new IOException("empty host");
        if (host.indexOf(':') >= 0 || isDigitDotted(host)) {
            // Literal address: parsed locally, no resolver involved
            try {
                return new InetAddress[]{InetAddress.getByName(host)};
            } catch (Throwable ex) {
                throw new IOException("bad address " + host + ": " + ex);
            }
        }
        synchronized (resLock) {
            Resolution r = resolutions.get(host);
            if (r != null && r.until > System.currentTimeMillis())
                return r.addrs;
        }
        InetAddress[] addrs = bootstrap(host);
        if (addrs == null || addrs.length == 0)
            // Never fall back to the system resolver here: its queries are
            // redirected back into this proxy and would recurse
            throw new IOException("bootstrap failed " + host);
        synchronized (resLock) {
            resolutions.put(host, new Resolution(addrs, System.currentTimeMillis() + CACHE_TTL));
        }
        return addrs;
    }

    private boolean isDigitDotted(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4)
            return false;
        for (String p : parts) {
            if (p.length() == 0 || p.length() > 3)
                return false;
            for (int i = 0; i < p.length(); i++)
                if (p.charAt(i) < '0' || p.charAt(i) > '9')
                    return false;
            if (Integer.parseInt(p) > 255)
                return false;
        }
        return true;
    }

    private InetAddress[] bootstrap(String host) {
        byte[] qA = buildQuery(host, 1);
        byte[] qAAAA = buildQuery(host, 28);
        if (qA == null || qAAAA == null)
            return null;
        for (String server : BOOTSTRAP) {
            InetAddress[] addrs = queryServer(server, qA, 1);
            if (addrs == null || addrs.length == 0)
                addrs = queryServer(server, qAAAA, 28);
            if (addrs != null && addrs.length > 0) {
                Log.i(TAG, "Bootstrapped " + host + " via " + server + " -> " + addrs[0]);
                return addrs;
            }
        }
        Log.w(TAG, "Bootstrap failed for " + host);
        return null;
    }

    private InetAddress[] queryServer(String server, byte[] query, int type) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            if (!vpn.protect(socket))
                Log.w(TAG, "DNS proxy protect failed");
            socket.setSoTimeout(UDP_TIMEOUT);
            InetAddress addr = InetAddress.getByName(server); // literal: no DNS
            socket.send(new DatagramPacket(query, query.length, addr, 53));
            byte[] buffer = new byte[2048];
            DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
            socket.receive(reply);
            return parseAnswers(Arrays.copyOf(reply.getData(), reply.getLength()), query, type);
        } catch (Throwable ex) {
            Log.w(TAG, "Bootstrap query " + server + " " + ex);
            return null;
        } finally {
            if (socket != null)
                try {
                    socket.close();
                } catch (Throwable ignored) {
                }
        }
    }

    private byte[] buildQuery(String host, int type) {
        try {
            int id = random.nextInt(0x10000);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(id >> 8);
            out.write(id);
            out.write(0x01); // RD
            out.write(0x00);
            out.write(0);
            out.write(1); // qdcount = 1
            for (int i = 0; i < 6; i++)
                out.write(0); // ancount/nscount/arcount
            for (String label : host.split("\\.")) {
                byte[] bytes = label.getBytes("UTF-8");
                if (bytes.length == 0 || bytes.length > 63)
                    return null;
                out.write(bytes.length);
                out.write(bytes, 0, bytes.length);
            }
            out.write(0);
            out.write(type >> 8);
            out.write(type);
            out.write(0); // class IN
            out.write(1);
            return out.toByteArray();
        } catch (Throwable ex) {
            Log.w(TAG, "buildQuery " + host + " " + ex);
            return null;
        }
    }

    private InetAddress[] parseAnswers(byte[] buf, byte[] query, int type) {
        try {
            if (buf.length < 12 || query.length < 12)
                return null;
            if ((buf[0] & 0xFF) != (query[0] & 0xFF) || (buf[1] & 0xFF) != (query[1] & 0xFF))
                return null;
            if ((buf[3] & 0x0F) != 0)
                return null;
            int ancount = ((buf[6] & 0xFF) << 8) | (buf[7] & 0xFF);
            int off = skipName(buf, 12) + 4; // question name + type/class
            List<InetAddress> found = new ArrayList<>();
            for (int i = 0; i < ancount && off < buf.length; i++) {
                off = skipName(buf, off);
                if (off + 10 > buf.length)
                    break;
                int atype = ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
                int rdlen = ((buf[off + 8] & 0xFF) << 8) | (buf[off + 9] & 0xFF);
                off += 10;
                if (off + rdlen > buf.length)
                    break;
                if (atype == 1 && rdlen == 4 && type == 1)
                    found.add(InetAddress.getByAddress(Arrays.copyOfRange(buf, off, off + 4)));
                else if (atype == 28 && rdlen == 16 && type == 28)
                    found.add(InetAddress.getByAddress(Arrays.copyOfRange(buf, off, off + 16)));
                off += rdlen;
            }
            return found.toArray(new InetAddress[0]);
        } catch (Throwable ex) {
            Log.w(TAG, "parseAnswers " + ex);
            return null;
        }
    }

    private int skipName(byte[] buf, int off) {
        while (off < buf.length) {
            int len = buf[off] & 0xFF;
            if (len == 0)
                return off + 1;
            if ((len & 0xC0) == 0xC0)
                return off + 2;
            off += 1 + len;
        }
        return off;
    }

    // ---- loop guard helpers ----

    private String upstreamHost(String type, String value) {
        try {
            if ("doh".equals(type))
                return new URL(value).getHost();
            return hostPart(value);
        } catch (Throwable ex) {
            return null;
        }
    }

    private String hostPart(String s) {
        int scheme = s.indexOf("://");
        if (scheme >= 0)
            s = s.substring(scheme + 3);
        int slash = s.indexOf('/');
        if (slash >= 0)
            s = s.substring(0, slash);
        int at = s.lastIndexOf('@');
        if (at >= 0)
            s = s.substring(at + 1);
        int colon = s.lastIndexOf(':');
        if (colon > 0 && s.indexOf(':') == colon)
            s = s.substring(0, colon);
        return s;
    }

    private int dotPort(String endpoint) {
        String s = endpoint;
        int scheme = s.indexOf("://");
        if (scheme >= 0)
            s = s.substring(scheme + 3);
        int slash = s.indexOf('/');
        if (slash >= 0)
            s = s.substring(0, slash);
        int colon = s.lastIndexOf(':');
        if (colon > 0 && s.indexOf(':') == colon)
            try {
                return Integer.parseInt(s.substring(colon + 1));
            } catch (Throwable ignored) {
            }
        return 853;
    }

    private String queryName(byte[] query) {
        try {
            if (query.length < 13)
                return null;
            int off = 12;
            StringBuilder sb = new StringBuilder();
            while (off < query.length) {
                int len = query[off] & 0xFF;
                if (len == 0)
                    break;
                if ((len & 0xC0) != 0)
                    return null;
                off++;
                if (off + len > query.length)
                    return null;
                if (sb.length() > 0)
                    sb.append('.');
                sb.append(new String(query, off, len, "UTF-8"));
                off += len;
            }
            return (sb.length() > 0 ? sb.toString() : null);
        } catch (Throwable ex) {
            return null;
        }
    }

    private byte[] answerFromCache(byte[] query) {
        try {
            if (query.length < 13)
                return null;
            int off = 12;
            while (off < query.length) {
                int len = query[off] & 0xFF;
                if (len == 0) {
                    off++;
                    break;
                }
                if ((len & 0xC0) != 0) {
                    off += 2;
                    break;
                }
                off += 1 + len;
            }
            if (off + 4 > query.length)
                return null;
            int qtype = ((query[off] & 0xFF) << 8) | (query[off + 1] & 0xFF);
            int qend = off + 4;

            String qname = queryName(query);
            if (qname == null)
                return null;

            InetAddress pick = null;
            synchronized (resLock) {
                Resolution r = resolutions.get(qname);
                if (r != null && r.until > System.currentTimeMillis())
                    for (InetAddress a : r.addrs) {
                        int alen = a.getAddress().length;
                        if ((qtype == 1 && alen == 4) || (qtype == 28 && alen == 16)) {
                            pick = a;
                            break;
                        }
                    }
            }
            if (pick == null)
                return null;

            byte[] addr = pick.getAddress();
            byte[] response = Arrays.copyOf(query, qend);
            response[2] = (byte) ((query[2] & 0xFF) | 0x80); // QR
            response[3] = (byte) ((query[3] & 0xFF) | 0x80); // RA
            response[6] = 0;
            response[7] = 1; // ancount
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(response, 0, response.length);
            out.write(0xC0); // pointer to the question name
            out.write(0x0C);
            out.write(qtype >> 8);
            out.write(qtype);
            out.write(0); // class IN
            out.write(1);
            out.write(0); // TTL
            out.write(0);
            out.write(0);
            out.write(60);
            out.write(addr.length >> 8);
            out.write(addr.length);
            out.write(addr, 0, addr.length);
            return out.toByteArray();
        } catch (Throwable ex) {
            Log.w(TAG, "answerFromCache " + ex);
            return null;
        }
    }

    // ---- shared IO ----

    private void readChunked(InputStream in, ByteArrayOutputStream body) throws IOException {
        while (true) {
            String line = readLine(in);
            if (line == null)
                break;
            int idx = line.indexOf(';');
            String sizeStr = (idx >= 0 ? line.substring(0, idx) : line).trim();
            int size;
            try {
                size = Integer.parseInt(sizeStr, 16);
            } catch (Throwable ex) {
                throw new IOException("Bad chunk size " + line);
            }
            if (size == 0)
                break;
            byte[] buf = new byte[size];
            int read = 0;
            while (read < size) {
                int r = in.read(buf, read, size - read);
                if (r < 0)
                    throw new IOException("Chunk EOF");
                read += r;
            }
            body.write(buf, 0, size);
            readLine(in); // trailing CRLF
        }
        // Consume optional trailers so a keep-alive connection stays aligned
        String trailer;
        while ((trailer = readLine(in)) != null && trailer.length() > 0) {
        }
    }

    private String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n')
                return sb.toString();
            if (c != '\r')
                sb.append((char) c);
            if (sb.length() > 8192)
                throw new IOException("Header line too long");
        }
        return (sb.length() > 0 ? sb.toString() : null);
    }

    private byte[] buildServfail(byte[] query) {
        try {
            if (query.length < 12)
                return null;
            // Find the end of the question section
            int off = 12;
            while (off < query.length && query[off] != 0) {
                int len = query[off] & 0xFF;
                if ((len & 0xC0) == 0xC0) {
                    off += 2;
                    break;
                }
                off += 1 + len;
            }
            off++;      // terminating zero
            off += 4;   // qtype + qclass
            if (off > query.length)
                off = query.length;
            byte[] response = Arrays.copyOf(query, off);
            response[2] = (byte) 0x81; // QR + RD
            response[3] = (byte) 0x82; // RA + RCODE=2 (SERVFAIL)
            for (int i = 6; i < 12; i++)
                response[i] = 0;       // ancount/nscount/arcount
            return response;
        } catch (Throwable ex) {
            return null;
        }
    }
}
