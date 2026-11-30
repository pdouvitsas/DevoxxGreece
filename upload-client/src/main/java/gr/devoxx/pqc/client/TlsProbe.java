package gr.devoxx.pqc.client;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;


 //Preflight probe (Demo 3): one TLS 1.3 handshake offering ONLY the given key exchange groups.
 //If the handshake completes, the server accepted one of them. No data is sent.

final class TlsProbe {

    enum Status { SUPPORTED, REJECTED, UNREACHABLE }

    record Outcome(Status status, String detail) {}

    private final SSLContext ctx;
    private final int timeoutMs;

    TlsProbe(int timeoutMs) throws GeneralSecurityException {
        this.timeoutMs = timeoutMs;
        this.ctx = SSLContext.getInstance("TLSv1.3");
        // Trust-all on purpose: we only test key exchange support and send nothing.
        ctx.init(null, new TrustManager[]{new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
    }

    Outcome probe(InetAddress addr, String host, int port, List<String> groups) {
        try (Socket raw = new Socket()) {
            raw.connect(new InetSocketAddress(addr, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            try (SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true)) {
                SSLParameters p = ssl.getSSLParameters();
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setNamedGroups(groups.toArray(String[]::new));
                p.setServerNames(List.of(new SNIHostName(host)));
                ssl.setSSLParameters(p);
                ssl.startHandshake();
                return new Outcome(Status.SUPPORTED, "");
            }
        } catch (SSLException e) {
            return new Outcome(Status.REJECTED, e.getMessage());
        } catch (IOException | IllegalArgumentException e) {
            return new Outcome(Status.UNREACHABLE, e.getMessage());
        }
    }
}
