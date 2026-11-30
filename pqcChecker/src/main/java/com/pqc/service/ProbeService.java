package com.pqc.service;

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
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.springframework.stereotype.Service;

import com.pqc.checker.Model.ProbeOutcome;
import com.pqc.checker.Model.Status;
import com.pqc.config.PqcProperties;

@Service
public class ProbeService {

    private final PqcProperties props;
    private final SSLContext ctx;

    public ProbeService(PqcProperties props) throws GeneralSecurityException {
        this.props = props;
        this.ctx = SSLContext.getInstance("TLSv1.3");
        // Trust-all: we only test key exchange support and send no data.
        ctx.init(null, new TrustManager[]{new TrustAnything()}, null);
    }

    public ProbeOutcome probe(InetAddress addr, String host, int port, List<String> groups) {
        long t0 = System.nanoTime();
        String offered = String.join(",", groups);
        try (Socket raw = new Socket()) {
            raw.connect(new InetSocketAddress(addr, port), props.getConnectTimeoutMs());
            raw.setSoTimeout(props.getReadTimeoutMs());
            try (SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true)) {
                SSLParameters p = ssl.getSSLParameters();
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setNamedGroups(groups.toArray(String[]::new)); // JDK 20+
                p.setServerNames(List.of(new SNIHostName(host)));
                ssl.setSSLParameters(p);
                ssl.startHandshake();
                SSLSession s = ssl.getSession();
                return new ProbeOutcome(Status.SUPPORTED, offered, s.getProtocol(),
                        s.getCipherSuite(), "", ms(t0));
            }
        } catch (SSLException e) {
            return new ProbeOutcome(Status.REJECTED, offered, "", "", brief(e), ms(t0));
        } catch (IOException | IllegalArgumentException e) {
            return new ProbeOutcome(Status.UNREACHABLE, offered, "", "", brief(e), ms(t0));
        }
    }

    private static long ms(long t0) {
        return (System.nanoTime() - t0) / 1_000_000;
    }

    private static String brief(Exception e) {
        String m = e.getClass().getSimpleName() + ": " + e.getMessage();
        return m.length() > 160 ? m.substring(0, 160) + "…" : m;
    }

    private static final class TrustAnything implements X509TrustManager {
        @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
        @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
