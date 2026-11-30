package com.pqc.checker;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class Model {
    private Model() {}

    public enum Status { SUPPORTED, REJECTED, UNREACHABLE }

    /** One TLS 1.3 handshake attempt with a restricted list of key exchange groups. */
    public record ProbeOutcome(Status status, String offeredGroups, String protocol,
                               String cipherSuite, String detail, long millis) {}

    public enum Verdict {
        HYBRID("Hybrid post-quantum key exchange supported"),
        CLASSICAL_ONLY("TLS 1.3 works, but no hybrid post-quantum key exchange"),
        NO_TLS13("TLS 1.3 handshake failed"),
        UNREACHABLE("Could not connect"),
        REFUSED("Host not allowed");

        public final String label;
        Verdict(String label) { this.label = label; }
    }

    public record CheckResult(String host, int port, String address, Verdict verdict,
                              ProbeOutcome classical, ProbeOutcome hybrid, String note,
                              Instant checkedAt) {}

    public record ScanReport(Instant startedAt, long millis, CheckResult control,
                             List<CheckResult> results, Map<Verdict, Long> counts) {
        public boolean controlOk() {
            return control != null && control.verdict() == Verdict.HYBRID;
        }
    }
}
