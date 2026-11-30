package gr.devoxx.pqc.client;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Demo 2 + 3, client side: uploads a manuscript only if the connection can use the hybrid
 * post-quantum key exchange ("fail closed").
 *
 *   --mode=strict     (default) preflight probe, then upload offering ONLY the hybrid group
 *   --mode=classical  offer classical groups only (what most clients do today), for contrast
 *   --no-preflight    rely on the handshake failing by itself
 *   --trust=PATH      PKCS12 trust store (for the self-signed demo server); default = JVM trust
 */
public final class UploadClient {

    private static final String HYBRID = "X25519MLKEM768";
    private static final List<String> CLASSICAL = List.of("x25519", "secp256r1");

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: UploadClient <https-url> <file> [--mode=strict|classical] [--no-preflight] [--trust=file.p12]");
            System.exit(1);
        }
        URI uri = URI.create(args[0]);
        Path file = Path.of(args[1]);
        boolean strict = true, preflight = true;
        String trust = null;
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--mode=classical" -> strict = false;
                case "--mode=strict" -> strict = true;
                case "--no-preflight" -> preflight = false;
                default -> {
                    if (args[i].startsWith("--trust=")) trust = args[i].substring("--trust=".length());
                    else { System.err.println("unknown option " + args[i]); System.exit(1); }
                }
            }
        }
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : 443;

        if (strict && preflight) {
            System.out.println("[preflight] checking " + host + ":" + port + " ...");
            TlsProbe probes = new TlsProbe(4000);
            InetAddress addr = InetAddress.getByName(host);
            TlsProbe.Outcome classical = probes.probe(addr, host, port, CLASSICAL);
            if (classical.status() != TlsProbe.Status.SUPPORTED) {
                refuse("cannot complete a TLS 1.3 handshake at all (" + classical.detail() + ")", 2);
            }
            TlsProbe.Outcome hybrid = probes.probe(addr, host, port, List.of(HYBRID));
            if (hybrid.status() != TlsProbe.Status.SUPPORTED) {
                refuse("server is reachable but does not accept hybrid key exchange", 2);
            }
            System.out.println("[preflight] OK: hybrid key exchange accepted");
        }

        // In strict mode every socket offers ONLY the hybrid group,
        // so a server without it makes the handshake fail and no request bytes are sent. ----
         List<String> groups = strict ? List.of(HYBRID) : CLASSICAL;
        SSLSocketFactory factory = new GroupsSocketFactory(sslContext(trust).getSocketFactory(), groups);

        if (!strict) {
            System.out.println("WARNING: offering classical key exchange only. Not quantum-safe.");
        }
        byte[] body = Files.readAllBytes(file);
        HttpsURLConnection conn = (HttpsURLConnection) uri.toURL().openConnection();
        conn.setSSLSocketFactory(factory);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(10000);
        conn.setRequestMethod("POST");
        conn.setRequestProperty("X-Title", file.getFileName().toString());
        conn.setDoOutput(true);
        conn.setFixedLengthStreamingMode(body.length);
        try {
            conn.connect(); // TLS handshake happens here, before any request bytes are written
            System.out.println("TLS: " + conn.getCipherSuite());
            try (var out = conn.getOutputStream()) {
                out.write(body);
            }
            int status = conn.getResponseCode();
            System.out.println("HTTP " + status);
            try (var in = status < 400 ? conn.getInputStream() : conn.getErrorStream()) {
                System.out.println(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
        } catch (IOException e) {
            if (strict) {
                System.out.println("BLOCKED: handshake failed, so nothing was uploaded. ("
                        + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
                System.exit(3);
            }
            throw e;
        }
    }

    /** Wraps a socket factory and pins the TLS 1.3 named groups on every socket it creates. */
    private static final class GroupsSocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        private final String[] groups;

        GroupsSocketFactory(SSLSocketFactory delegate, List<String> groups) {
            this.delegate = delegate;
            this.groups = groups.toArray(String[]::new);
        }

        private Socket pin(Socket s) {
            if (s instanceof SSLSocket ssl) {
                SSLParameters p = ssl.getSSLParameters();
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setNamedGroups(groups);
                ssl.setSSLParameters(p);
            }
            return s;
        }

        @Override public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }
        @Override public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }
        @Override public Socket createSocket() throws IOException { return pin(delegate.createSocket()); }
        @Override public Socket createSocket(Socket s, String h, int port, boolean auto) throws IOException {
            return pin(delegate.createSocket(s, h, port, auto));
        }
        @Override public Socket createSocket(String h, int port) throws IOException {
            return pin(delegate.createSocket(h, port));
        }
        @Override public Socket createSocket(String h, int port, InetAddress la, int lp) throws IOException {
            return pin(delegate.createSocket(h, port, la, lp));
        }
        @Override public Socket createSocket(InetAddress a, int port) throws IOException {
            return pin(delegate.createSocket(a, port));
        }
        @Override public Socket createSocket(InetAddress a, int port, InetAddress la, int lp) throws IOException {
            return pin(delegate.createSocket(a, port, la, lp));
        }
    }

    private static void refuse(String reason, int code) {
        System.out.println("REFUSED: " + reason + ". Nothing was uploaded.");
        System.exit(code);
    }

    private static SSLContext sslContext(String trustPath) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        if (trustPath == null) {
            ctx.init(null, null, null); // normal JVM trust store: use this for real APIs
            return ctx;
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(Path.of(trustPath))) {
            ks.load(in, "changeit".toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }
}
