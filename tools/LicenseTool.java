import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

/**
 * NetMoat offline license tool (GPLv3).
 *
 *   javac -d tools/build tools/LicenseTool.java
 *   java -cp tools/build LicenseTool keygen ~/netmoat-keys
 *   java -cp tools/build LicenseTool sign ~/netmoat-keys/private.b64 pro buyer@example.com
 *   java -cp tools/build LicenseTool verify ~/netmoat-keys/public.b64 NM1....
 *
 * The private key never goes into the public repository. Only the public key
 * is embedded in the app. Licenses are signed offline, so no server and no
 * payment SDK are required.
 */
public class LicenseTool {
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: keygen <dir> | sign <private.b64> <tier> [email] [product] [prefix] | verify <public.b64> <key> [prefix]");
            System.exit(2);
        }

        switch (args[0]) {
            case "keygen": {
                File dir = new File(args[1]);
                if (!dir.exists() && !dir.mkdirs())
                    throw new IOException("cannot create " + dir);
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048, new SecureRandom());
                KeyPair kp = kpg.generateKeyPair();
                write(new File(dir, "private.b64"), Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
                write(new File(dir, "public.b64"), Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
                System.out.println("private=" + new File(dir, "private.b64"));
                System.out.println("public=" + new File(dir, "public.b64"));
                break;
            }
            case "sign": {
                PrivateKey key = readPrivate(args[1]);
                String tier = args[2].toLowerCase(Locale.ROOT);
                if (!tier.equals("lite") && !tier.equals("budget") && !tier.equals("pro"))
                    throw new IllegalArgumentException("tier must be lite, budget or pro");
                String email = (args.length > 3 ? args[3] : "");
                // product id + key prefix identify which app may use this key.
                // Every app checks its own product id, so one key toolchain can
                // serve several products: pass their id and prefix as args 4/5.
                String product = (args.length > 4 ? args[4] : "netmoat");
                String prefix = (args.length > 5 ? args[5] : "NM1");
                String payload = "product=" + product + ";tier=" + tier +
                        ";issued=" + (System.currentTimeMillis() / 1000) +
                        ";ref=" + UUID.randomUUID().toString().substring(0, 8) +
                        (email.isEmpty() ? "" : ";email=" + email);
                byte[] sig = sign(payload.getBytes(StandardCharsets.UTF_8), key);
                System.out.println(prefix + "." + B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) +
                        "." + B64.encodeToString(sig));
                break;
            }
            case "verify": {
                PublicKey key = readPublic(args[1]);
                String[] parts = args[2].split("\\.");
                String expect = (args.length > 3 ? args[3] : "NM1");
                if (parts.length != 3 || !expect.equals(parts[0]))
                    throw new IllegalArgumentException("not a " + expect + " key");
                byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
                byte[] sig = Base64.getUrlDecoder().decode(parts[2]);
                Signature s = Signature.getInstance("SHA256withRSA");
                s.initVerify(key);
                s.update(payload);
                System.out.println(s.verify(sig) ? "VALID " + new String(payload, StandardCharsets.UTF_8) : "INVALID");
                break;
            }
            default:
                System.err.println("unknown command");
                System.exit(2);
        }
    }

    private static byte[] sign(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    private static PrivateKey readPrivate(String file) throws Exception {
        byte[] der = Base64.getDecoder().decode(read(file).trim());
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static PublicKey readPublic(String file) throws Exception {
        byte[] der = Base64.getDecoder().decode(read(file).trim());
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private static String read(String file) throws IOException {
        return new String(Files.readAllBytes(Paths.get(file)), StandardCharsets.US_ASCII);
    }

    private static void write(File file, String value) throws IOException {
        Files.write(file.toPath(), value.getBytes(StandardCharsets.US_ASCII));
        file.setReadable(false, false);
        file.setReadable(true, true);
        file.setWritable(false, false);
        file.setWritable(true, true);
    }
}
