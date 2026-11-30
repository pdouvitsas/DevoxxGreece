package com.pqc.checker;

import java.net.IDN;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

import com.pqc.config.PqcProperties;

@Component
public class HostPolicy {

    private static final Pattern HOSTNAME = Pattern.compile(
            "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$");

    private final PqcProperties props;

    public HostPolicy(PqcProperties props) {
        this.props = props;
    }

    public String normalize(String raw) {
        String h = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        h = h.replaceFirst("^[a-z]+://", "");
        int cut = h.indexOf('/');
        if (cut >= 0) h = h.substring(0, cut);
        int colon = h.lastIndexOf(':');
        if (colon >= 0 && h.indexOf(':') == colon) h = h.substring(0, colon); // drop :port
        try {
            return IDN.toASCII(h);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    public int portOf(String raw) {
        String h = raw == null ? "" : raw.trim().replaceFirst("^[A-Za-z]+://", "");
        int cut = h.indexOf('/');
        if (cut >= 0) h = h.substring(0, cut);
        int colon = h.lastIndexOf(':');
        if (colon >= 0 && h.indexOf(':') == colon) {
            try {
                return Integer.parseInt(h.substring(colon + 1));
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return 443;
    }

    public boolean validName(String host) {
        if (props.isAllowPrivateHosts() && host.equals("localhost")) return true;
        return HOSTNAME.matcher(host).matches();
    }

    public boolean portAllowed(int port) {
        return port == 443 || (props.isAllowPrivateHosts() && port > 0 && port < 65536);
    }

    public InetAddress resolvePublic(String host) throws UnknownHostException {
        InetAddress[] all = InetAddress.getAllByName(host);
        for (InetAddress a : all) {
            if (!props.isAllowPrivateHosts() && !isPublic(a)) {
                throw new IllegalArgumentException(host + " resolves to a non-public address");
            }
        }
        return all[0];
    }

    static boolean isPublic(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress()) return false;
        byte[] b = a.getAddress();
        if (b.length == 4) {
            int b0 = b[0] & 0xFF, b1 = b[1] & 0xFF;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false; // CGNAT 100.64.0.0/10
            if (b0 == 0) return false;
        } else if ((b[0] & 0xFE) == 0xFC) {
            return false; // IPv6 unique local fc00::/7
        }
        return true;
    }
}
