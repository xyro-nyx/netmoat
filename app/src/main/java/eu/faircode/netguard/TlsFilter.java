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
import android.net.VpnService;
import android.util.Log;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * Optional local HTTPS filtering (off by default).
 * <p>
 * TCP connections to port 443 of selected apps are redirected to this
 * loopback TLS-terminating proxy (see ServiceSinkhole.prepareForwarding).
 * The proxy recovers the original destination from the TLS SNI extension,
 * connects upstream on a protected socket and pipes both directions, so the
 * traffic can be inspected/filtered like plain HTTP. A locally generated CA
 * signs a per-host leaf certificate on demand; the user must install the CA
 * certificate for filtered apps that trust user CAs.
 */
public class TlsFilter {
    private static final String TAG = "NetGuard.TlsFilter";

    public static final String HOST = "127.0.0.1";
    public static final int PORT = 15443;

    private static final String CA_CN = "NetMoat HTTPS Filter CA";
    private static final String CA_CERT_FILE = "https_ca.crt";
    private static final String CA_KEY_FILE = "https_ca.pk8";

    private static X509Certificate sCaCert;
    private static PrivateKey sCaKey;

    private final Context context;
    private final VpnService vpn;

    private volatile boolean running = false;
    private ServerSocketHolder holder = null;
    private SSLContext serverCtx;
    private ExecutorService pool;
    private final Set<Socket> active = Collections.newSetFromMap(new ConcurrentHashMap<Socket, Boolean>());
    private final Map<String, Leaf> leaves = new ConcurrentHashMap<>();
    private final Map<Socket, String> sniBySocket = new ConcurrentHashMap<>();

    private X509Certificate caCert;
    private PrivateKey caKey;

    private static class Leaf {
        final X509Certificate[] chain;
        final PrivateKey key;

        Leaf(X509Certificate[] chain, PrivateKey key) {
            this.chain = chain;
            this.key = key;
        }
    }

    // Holder so the accept thread and stop() share the server socket safely
    private static class ServerSocketHolder {
        volatile java.net.ServerSocket socket;
    }

    public TlsFilter(VpnService vpn) {
        this.context = vpn;
        this.vpn = vpn;
    }

    // region Certificate authority

    private static File caCertFile(Context context) {
        return new File(context.getFilesDir(), CA_CERT_FILE);
    }

    private static File caKeyFile(Context context) {
        return new File(context.getFilesDir(), CA_KEY_FILE);
    }

    private static synchronized void ensureCa(Context context) throws Exception {
        if (sCaCert != null && sCaKey != null)
            return;

        File fc = caCertFile(context);
        File fk = caKeyFile(context);
        if (fc.exists() && fk.exists()) {
            try {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                InputStream in = new FileInputStream(fc);
                try {
                    sCaCert = (X509Certificate) cf.generateCertificate(in);
                } finally {
                    in.close();
                }
                byte[] der = readFile(fk);
                sCaKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
                return;
            } catch (Throwable ex) {
                Log.w(TAG, "CA load failed, regenerating: " + ex);
                sCaCert = null;
                sCaKey = null;
                fc.delete();
                fk.delete();
            }
        }

        // Generate a new EC P-256 self-signed CA
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        nb.addRDN(BCStyle.CN, CA_CN);
        X500Name name = nb.build();

        Date notBefore = new Date(System.currentTimeMillis() - 5 * 60 * 1000L);
        Date notAfter = new Date(System.currentTimeMillis() + 10L * 365 * 24 * 60 * 60 * 1000L);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, new BigInteger(128, new SecureRandom()), notBefore, notAfter, name, kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
        builder.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(kp.getPublic()));
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate())));

        sCaCert = cert;
        sCaKey = kp.getPrivate();
        writeFile(fc, cert.getEncoded());
        writeFile(fk, kp.getPrivate().getEncoded());
        Log.i(TAG, "Generated CA " + CA_CN);
    }

    /**
     * DER bytes of the local CA certificate, for the system install intent.
     */
    public static byte[] getCaDer(Context context) {
        try {
            ensureCa(context);
            return sCaCert.getEncoded();
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    /**
     * PEM text of the local CA certificate ("netmoat-ca.pem"), for saving
     * to a file the user can install as a user CA or inspect/share.
     */
    public static byte[] getCaPem(Context context) {
        String body = android.util.Base64.encodeToString(getCaDer(context), android.util.Base64.NO_WRAP);
        StringBuilder pem = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < body.length(); i += 64)
            pem.append(body, i, Math.min(body.length(), i + 64)).append('\n');
        pem.append("-----END CERTIFICATE-----\n");
        return pem.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    }

    private static byte[] readFile(File file) throws IOException {
        FileInputStream in = new FileInputStream(file);
        try {
            byte[] data = new byte[(int) file.length()];
            int off = 0;
            while (off < data.length) {
                int r = in.read(data, off, data.length - off);
                if (r < 0)
                    break;
                off += r;
            }
            return data;
        } finally {
            in.close();
        }
    }

    private static void writeFile(File file, byte[] data) throws IOException {
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(data);
        } finally {
            out.close();
        }
    }

    // endregion

    // region Lifecycle

    public boolean start() {
        try {
            ensureCa(context);
            caCert = sCaCert;
            caKey = sCaKey;

            serverCtx = SSLContext.getInstance("TLS");
            serverCtx.init(new KeyManager[]{new SniKeyManager()}, null, new SecureRandom());

            pool = Executors.newCachedThreadPool();
            holder = new ServerSocketHolder();
            running = true;

            final CountDownLatch latch = new CountDownLatch(1);
            final AtomicBoolean bound = new AtomicBoolean(false);
            Thread accept = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        java.net.ServerSocket ss = new java.net.ServerSocket();
                        ss.setReuseAddress(true);
                        ss.bind(new InetSocketAddress(InetAddress.getByName(HOST), PORT), 64);
                        holder.socket = ss;
                        bound.set(true);
                    } catch (Throwable ex) {
                        Log.e(TAG, "bind " + HOST + ":" + PORT + " failed: " + ex);
                    } finally {
                        latch.countDown();
                    }
                    if (bound.get())
                        acceptLoop();
                }
            }, "TlsFilter-accept");
            accept.setDaemon(true);
            accept.start();

            if (!latch.await(3, TimeUnit.SECONDS) || !bound.get()) {
                stop();
                return false;
            }

            Log.i(TAG, "HTTPS filter listening on " + HOST + ":" + PORT);
            return true;
        } catch (Throwable ex) {
            Log.e(TAG, "start failed: " + ex + "\n" + Log.getStackTraceString(ex));
            stop();
            return false;
        }
    }

    public boolean isRunning() {
        java.net.ServerSocket ss = (holder == null ? null : holder.socket);
        return running && ss != null && ss.isBound() && !ss.isClosed();
    }

    public void stop() {
        running = false;
        if (holder != null && holder.socket != null) {
            try {
                holder.socket.close();
            } catch (Throwable ignored) {
            }
        }
        holder = null;
        for (Socket s : active) {
            try {
                s.close();
            } catch (Throwable ignored) {
            }
        }
        active.clear();
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
        leaves.clear();
        sniBySocket.clear();
        Log.i(TAG, "HTTPS filter stopped");
    }

    private void acceptLoop() {
        while (running) {
            try {
                java.net.ServerSocket ss = holder.socket;
                if (ss == null)
                    break;
                final Socket client = ss.accept();
                if (!running) {
                    client.close();
                    break;
                }
                client.setKeepAlive(true);
                active.add(client);
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        handle(client);
                    }
                });
            } catch (Throwable ex) {
                if (running)
                    Log.w(TAG, "accept: " + ex);
                break;
            }
        }
    }

    // endregion

    // region Connection handling

    private void handle(Socket client) {
        SSLSocket local = null;
        Socket upSock = null;
        SSLSocket up = null;
        try {
            // Terminate TLS locally; SNI-aware key manager picks the leaf
            local = (SSLSocket) serverCtx.getSocketFactory()
                    .createSocket(client, null, client.getPort(), true);
            local.setUseClientMode(false);
            local.setSoTimeout(20000); // handshake timeout
            local.startHandshake();
            local.setSoTimeout(0);

            String sni = extractSni(local);
            if (sni == null || sni.length() == 0) {
                Log.i(TAG, "No SNI from client, closing");
                return;
            }

            InetAddress target = resolve(sni);
            if (target == null) {
                Log.i(TAG, "Refusing private/loopback target for " + sni);
                return;
            }

            upSock = new Socket();
            if (!vpn.protect(upSock))
                Log.w(TAG, "protect failed for " + sni);
            upSock.setKeepAlive(true);
            upSock.connect(new InetSocketAddress(target, 443), 15000);
            upSock.setSoTimeout(20000);

            SSLSocketFactory def = (SSLSocketFactory) SSLSocketFactory.getDefault();
            up = (SSLSocket) def.createSocket(upSock, sni, 443, true);
            up.setUseClientMode(true);
            up.startHandshake();
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, up.getSession()))
                throw new SSLException("upstream hostname mismatch for " + sni);
            upSock.setSoTimeout(0);

            final SSLSocket c = local;
            final SSLSocket u = up;
            Thread toUp = pump(c, u);
            Thread toClient = pump(u, c);
            toUp.start();
            toClient.start();
            toUp.join();
            toClient.join();
        } catch (Throwable ex) {
            if (running)
                Log.i(TAG, "session failed: " + ex);
        } finally {
            close(local);
            close(up);
            close(upSock);
            close(client);
            active.remove(client);
        }
    }

    private Thread pump(final SSLSocket from, final SSLSocket to) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    InputStream in = from.getInputStream();
                    OutputStream out = to.getOutputStream();
                    byte[] buf = new byte[16384];
                    int r;
                    while (running && (r = in.read(buf)) >= 0) {
                        out.write(buf, 0, r);
                        out.flush();
                    }
                } catch (Throwable ignored) {
                } finally {
                    try {
                        to.shutdownOutput();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "TlsFilter-pump");
        t.setDaemon(true);
        return t;
    }

    private static void close(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private String extractSni(SSLSocket ssl) {
        try {
            SSLSession session = ssl.getSession();
            if (session instanceof ExtendedSSLSession) {
                List<SNIServerName> names = ((ExtendedSSLSession) session).getRequestedServerNames();
                for (SNIServerName name : names)
                    if (name instanceof SNIHostName)
                        return ((SNIHostName) name).getAsciiName();
            }
        } catch (Throwable ex) {
            Log.w(TAG, "session SNI: " + ex);
        }
        return sniBySocket.get(ssl);
    }

    /**
     * Resolve the SNI host without leaking to link-local/loopback targets
     * (which would recurse back into this proxy). Uses the regular resolver,
     * which goes through the VPN DNS stack like any other app.
     */
    private static InetAddress resolve(String host) {
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress addr : addrs)
                if (!isPrivate(addr))
                    return addr;
        } catch (Throwable ex) {
            Log.i(TAG, "resolve " + host + ": " + ex);
        }
        return null;
    }

    private static boolean isPrivate(InetAddress addr) {
        if (addr.isLoopbackAddress() || addr.isAnyLocalAddress() ||
                addr.isLinkLocalAddress() || addr.isSiteLocalAddress())
            return true;
        byte[] b = addr.getAddress();
        if (b.length == 16 && (b[0] & 0xFE) == 0xFC) // fc00::/7 unique local
            return true;
        return false;
    }

    // endregion

    // region Key manager

    private String prepareLeaf(String host) {
        if (host == null || host.length() == 0)
            host = "unknown";
        host = host.toLowerCase(java.util.Locale.ROOT);
        if (host.length() > 253)
            return null;
        if (leaves.containsKey(host))
            return host;
        try {
            leaves.put(host, createLeaf(host));
            return host;
        } catch (Throwable ex) {
            Log.e(TAG, "leaf for " + host + ": " + ex + "\n" + Log.getStackTraceString(ex));
            return null;
        }
    }

    private Leaf createLeaf(String host) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        X500Name issuer = new X509CertificateHolder(caCert.getEncoded()).getSubject();
        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        nb.addRDN(BCStyle.CN, host);
        X500Name subject = nb.build();

        Date notBefore = new Date(System.currentTimeMillis() - 5 * 60 * 1000L);
        Date notAfter = new Date(System.currentTimeMillis() + 2L * 365 * 24 * 60 * 60 * 1000L);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer, new BigInteger(128, new SecureRandom()), notBefore, notAfter, subject, kp.getPublic());

        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(caCert.getPublicKey()));
        builder.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, false, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, host)));

        X509Certificate leaf = new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKey)));
        return new Leaf(new X509Certificate[]{leaf, caCert}, kp.getPrivate());
    }

    private class SniKeyManager extends X509ExtendedKeyManager {
        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return new String[0];
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuerPrincipals) {
            return new String[0];
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuerPrincipals, Socket socket) {
            String host = null;
            if (socket instanceof SSLSocket) {
                SSLSocket ssl = (SSLSocket) socket;
                host = sniFromSession(ssl.getSession());
                if (host != null)
                    sniBySocket.put(ssl, host);
            }
            return prepareLeaf(host);
        }

        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuerPrincipals, SSLEngine engine) {
            String host = null;
            if (engine != null)
                host = sniFromSession(engine.getHandshakeSession());
            return prepareLeaf(host);
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            Leaf leaf = (alias == null ? null : leaves.get(alias));
            return (leaf == null ? null : leaf.chain);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            Leaf leaf = (alias == null ? null : leaves.get(alias));
            return (leaf == null ? null : leaf.key);
        }
    }

    private static String sniFromSession(SSLSession session) {
        try {
            if (session instanceof ExtendedSSLSession) {
                List<SNIServerName> names = ((ExtendedSSLSession) session).getRequestedServerNames();
                for (SNIServerName name : names)
                    if (name instanceof SNIHostName)
                        return ((SNIHostName) name).getAsciiName();
            }
        } catch (Throwable ex) {
            Log.w(TAG, "SNI from session: " + ex);
        }
        return null;
    }

    // endregion
}
