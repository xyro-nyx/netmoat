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
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Local DNS proxy for encrypted upstream resolvers (DoH/DoT/DoQ).
 *
 * When an encrypted upstream is configured, ServiceSinkhole redirects all
 * DNS traffic from the tunnel to this proxy on 127.0.0.1:15353, which
 * forwards the queries to the configured endpoint over a protected socket.
 * The resolver seen in leak tests is then the configured provider instead
 * of the system or fallback resolver.
 */
public class DnsProxy {
    private static final String TAG = "NetGuard.DnsProxy";

    public static final String HOST = "127.0.0.1";
    public static final int PORT = 15353;
    private static final int TIMEOUT = 5000;
    private static final int MAX_MSG = 4096;

    private static volatile boolean running = false;

    private final VpnService vpn;
    private DatagramSocket udp = null;
    private ServerSocket tcp = null;
    private Thread udpThread = null;
    private Thread tcpThread = null;
    private ExecutorService pool = null;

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

        pool = Executors.newFixedThreadPool(4);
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
        if (type != null && value != null && value.length() > 0)
            try {
                byte[] response;
                if ("doh".equals(type))
                    response = doh(value, query);
                else if ("dot".equals(type))
                    response = dot(value, query);
                else
                    response = plain(value, query);
                if (response != null)
                    return response;
                Log.w(TAG, "DNS upstream " + type + "=" + value + " no response");
            } catch (Throwable ex) {
                Log.w(TAG, "DNS upstream " + type + "=" + value + " failed " + ex);
            }

        // Fall back to the system resolver so lookups keep working
        List<String> sysDns = Util.getDefaultDNS(vpn);
        for (String server : sysDns)
            try {
                byte[] response = plain(server, query);
                if (response != null)
                    return response;
            } catch (Throwable ignored) {
            }

        return buildServfail(query);
    }

    private byte[] doh(String url, byte[] query) throws IOException {
        URL u = new URL(url);
        String host = u.getHost();
        if (host == null || host.length() == 0)
            throw new IOException("Invalid DoH URL " + url);
        int port = (u.getPort() > 0 ? u.getPort() : 443);
        String path = (u.getFile().length() == 0 ? "/" : u.getFile());
        boolean secure = !"http".equalsIgnoreCase(u.getProtocol());

        Socket raw = new Socket();
        if (!vpn.protect(raw))
            Log.w(TAG, "DNS proxy protect failed");
        raw.connect(new InetSocketAddress(host, port), TIMEOUT);
        raw.setSoTimeout(TIMEOUT);

        Socket socket = raw;
        if (secure) {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            socket = factory.createSocket(raw, host, port, true);
            socket.setSoTimeout(TIMEOUT);
            ((SSLSocket) socket).startHandshake();
        }

        try {
            OutputStream out = socket.getOutputStream();
            StringBuilder headers = new StringBuilder();
            headers.append("POST ").append(path).append(" HTTP/1.1\r\n");
            headers.append("Host: ").append(host).append("\r\n");
            headers.append("Content-Type: application/dns-message\r\n");
            headers.append("Accept: application/dns-message\r\n");
            headers.append("Content-Length: ").append(query.length).append("\r\n");
            headers.append("Connection: close\r\n\r\n");
            out.write(headers.toString().getBytes("ISO-8859-1"));
            out.write(query);
            out.flush();

            return readHttpResponse(socket.getInputStream());
        } finally {
            try {
                socket.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private byte[] dot(String endpoint, byte[] query) throws IOException {
        String server = endpoint;
        int port = 853;
        int colon = endpoint.lastIndexOf(':');
        if (colon > 0 && endpoint.indexOf(':') == colon)
            try {
                port = Integer.parseInt(endpoint.substring(colon + 1));
                server = endpoint.substring(0, colon);
            } catch (Throwable ignored) {
            }

        Socket raw = new Socket();
        if (!vpn.protect(raw))
            Log.w(TAG, "DNS proxy protect failed");
        raw.connect(new InetSocketAddress(server, port), TIMEOUT);
        raw.setSoTimeout(TIMEOUT);

        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) factory.createSocket(raw, server, port, true);
        ssl.setSoTimeout(TIMEOUT);
        try {
            ssl.startHandshake();
            OutputStream out = ssl.getOutputStream();
            out.write(new byte[]{(byte) (query.length >> 8), (byte) query.length});
            out.write(query);
            out.flush();

            DataInputStream in = new DataInputStream(ssl.getInputStream());
            int len = in.readUnsignedShort();
            if (len == 0 || len > MAX_MSG)
                throw new IOException("DoT bad length " + len);
            byte[] response = new byte[len];
            in.readFully(response);
            return response;
        } finally {
            try {
                ssl.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private byte[] plain(String endpoint, byte[] query) throws IOException {
        String server = endpoint;
        int port = 53;

        int scheme = server.indexOf("://");
        if (scheme >= 0)
            server = server.substring(scheme + 3);
        int slash = server.indexOf('/');
        if (slash >= 0)
            server = server.substring(0, slash);
        int colon = server.lastIndexOf(':');
        if (colon > 0 && server.indexOf(':') == colon)
            try {
                port = Integer.parseInt(server.substring(colon + 1));
                server = server.substring(0, colon);
            } catch (Throwable ignored) {
            }

        InetAddress addr = InetAddress.getByName(server);
        DatagramSocket socket = new DatagramSocket();
        try {
            if (!vpn.protect(socket))
                Log.w(TAG, "DNS proxy protect failed");
            socket.setSoTimeout(TIMEOUT);
            socket.send(new DatagramPacket(query, query.length, addr, port));
            byte[] buffer = new byte[8192];
            DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
            socket.receive(reply);
            return Arrays.copyOf(reply.getData(), reply.getLength());
        } finally {
            try {
                socket.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private byte[] readHttpResponse(InputStream in) throws IOException {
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
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (chunked)
            return readChunked(in, body);

        if (contentLength >= 0) {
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
        }

        byte[] result = body.toByteArray();
        if (result.length < 12)
            throw new IOException("DoH body too short " + result.length);
        return result;
    }

    private byte[] readChunked(InputStream in, ByteArrayOutputStream body) throws IOException {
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
        byte[] result = body.toByteArray();
        if (result.length < 12)
            throw new IOException("DoH chunked body too short");
        return result;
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
