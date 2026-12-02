// Lab 023: Java JSSE as a TLS 1.3 server and client, default settings.
//
//   java -cp /usr/local/lib/java-lab Lab server PORT
//   java -cp /usr/local/lib/java-lab Lab client PORT COUNT BIND [resume]
//
// Groups follow the JDK default unless -Djdk.tls.namedGroups=... is given.
// Without "resume" every connection gets a new SSLContext, so no session
// is resumed; with it, one context is kept and JSSE resumes on its own.
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import javax.net.ssl.*;

public class Lab {
    static double now() { return System.currentTimeMillis() / 1000.0; }

    static byte[] pem(String path, String type) throws IOException {
        String s = Files.readString(Path.of(path));
        int a = s.indexOf("-----BEGIN " + type + "-----"), b = s.indexOf("-----END " + type + "-----");
        return Base64.getMimeDecoder().decode(s.substring(a + type.length() + 16, b));
    }

    static SSLContext serverContext() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new FileInputStream("/lab/pki/server.crt"));
        PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pem("/lab/pki/server.key", "PRIVATE KEY")));
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        char[] pw = "lab".toCharArray();
        ks.setKeyEntry("server", key, pw, new java.security.cert.Certificate[] { cert });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    static SSLContext clientContext() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        KeyStore ts = KeyStore.getInstance("PKCS12");
        ts.load(null, null);
        ts.setCertificateEntry("ca", cf.generateCertificate(new FileInputStream("/lab/pki/ca.crt")));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }

    static String q(String s) { return s == null ? "null" : "\"" + s.replace("\\", "\\\\").replace("\"", "'") + "\""; }

    public static void main(String[] a) throws Exception {
        int port = Integer.parseInt(a[1]);
        if (a[0].equals("server")) {
            SSLServerSocket ss = (SSLServerSocket) serverContext().getServerSocketFactory()
                .createServerSocket(port, 50, InetAddress.getByName("127.0.0.1"));
            ss.setEnabledProtocols(new String[] { "TLSv1.3" });
            System.err.println("ready " + port);
            while (true) {
                double t0 = now();
                String err = null, peer = null;
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    peer = s.getRemoteSocketAddress().toString();
                    s.setSoTimeout(5000);
                    try { s.startHandshake(); } catch (IOException e) { err = e.toString(); }
                } catch (IOException e) { if (err == null) err = e.toString(); }
                System.out.println("{\"role\":\"server\",\"stack\":\"java\",\"port\":" + port + ",\"peer\":" + q(peer)
                    + ",\"t_start\":" + t0 + ",\"t_end\":" + now() + ",\"ok\":" + (err == null) + ",\"err\":" + q(err) + "}");
                System.out.flush();
            }
        }
        int count = Integer.parseInt(a[2]);
        InetAddress bind = InetAddress.getByName(a[3]);
        boolean resume = a.length > 4 && a[4].equals("resume");
        SSLContext shared = resume ? clientContext() : null;
        for (int i = 0; i < count; i++) {
            double t0 = now();
            String err = null;
            boolean resumed = false;
            SSLContext ctx = resume ? shared : clientContext();
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(InetAddress.getByName("127.0.0.1"), port, bind, 0)) {
                s.setSoTimeout(5000);
                SSLParameters p = s.getSSLParameters();
                p.setServerNames(java.util.List.of(new SNIHostName("lab.test")));
                p.setEndpointIdentificationAlgorithm("HTTPS");
                p.setProtocols(new String[] { "TLSv1.3" });
                s.setSSLParameters(p);
                try {
                    s.startHandshake();
                    // Give the server's session tickets a moment to arrive before closing.
                    s.setSoTimeout(300);
                    try { s.getInputStream().read(); } catch (IOException ignored) { }
                } catch (IOException e) { err = e.toString(); }
            } catch (IOException e) { if (err == null) err = e.toString(); }
            System.out.println("{\"role\":\"client\",\"stack\":\"java\",\"i\":" + i + ",\"src\":" + q(a[3]) + ",\"port\":" + port
                + ",\"t_start\":" + t0 + ",\"t_end\":" + now() + ",\"ok\":" + (err == null) + ",\"err\":" + q(err) + "}");
            System.out.flush();
        }
    }
}
