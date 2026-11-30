package com.pqc.service;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import org.springframework.stereotype.Service;

import com.pqc.checker.HostPolicy;
import com.pqc.checker.Model.*;
import com.pqc.config.PqcProperties;

@Service
public class CheckerService {

    private final HostPolicy policy;
    private final ProbeService probes;
    private final PqcProperties props;

    public CheckerService(HostPolicy policy, ProbeService probes, PqcProperties props) {
        this.policy = policy;
        this.probes = probes;
        this.props = props;
    }

    public CheckResult check(String rawHost) {
        return check(rawHost, policy.portOf(rawHost));
    }

    public CheckResult check(String rawHost, int port) {
        String host = policy.normalize(rawHost);
        if (!policy.validName(host) || !policy.portAllowed(port)) {
            return refused(host.isEmpty() ? String.valueOf(rawHost) : host, port,
                    "Enter a public hostname such as example.gr (port 443 only).");
        }
        InetAddress addr;
        try {
            addr = policy.resolvePublic(host);
        } catch (IllegalArgumentException e) {
            return refused(host, port, e.getMessage());
        } catch (java.net.UnknownHostException e) {
            return new CheckResult(host, port, "", Verdict.UNREACHABLE, null, null,
                    "DNS lookup failed.", Instant.now());
        }

        ProbeOutcome classical = probes.probe(addr, host, port, props.getClassicalGroups());
        if (classical.status() != Status.SUPPORTED) {
            Verdict v = classical.status() == Status.UNREACHABLE ? Verdict.UNREACHABLE : Verdict.NO_TLS13;
            return new CheckResult(host, port, addr.getHostAddress(), v, classical, null,
                    "", Instant.now());
        }
        ProbeOutcome hybrid = probes.probe(addr, host, port, List.of(props.getHybridGroup()));
        Verdict v = hybrid.status() == Status.SUPPORTED ? Verdict.HYBRID : Verdict.CLASSICAL_ONLY;
        return new CheckResult(host, port, addr.getHostAddress(), v, classical, hybrid,
                "", Instant.now());
    }

    private static CheckResult refused(String host, int port, String note) {
        return new CheckResult(host, port, "", Verdict.REFUSED, null, null, note, Instant.now());
    }
}
