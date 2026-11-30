package com.pqc.service;


import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import com.pqc.checker.Model.CheckResult;
import com.pqc.checker.Model.ScanReport;
import com.pqc.checker.Model.Verdict;
import com.pqc.config.PqcProperties;

@Service
public class ScanService {

    private final CheckerService checker;
    private final PqcProperties props;
    private final AtomicReference<ScanReport> last = new AtomicReference<>();
    private final Semaphore gate = new Semaphore(8); // be polite to the targets

    public ScanService(CheckerService checker, PqcProperties props) {
        this.checker = checker;
        this.props = props;
    }

    public ScanReport last() {
        return last.get();
    }

    public ScanReport scan() throws IOException, InterruptedException {
        long t0 = System.nanoTime();
        Instant started = Instant.now();
        List<String> hosts = loadHosts();
        List<Future<CheckResult>> futures = new ArrayList<>();
        try (var exec = Executors.newVirtualThreadPerTaskExecutor()) {
            futures.add(exec.submit(() -> checker.check(props.getControlHost())));
            for (String h : hosts) {
                futures.add(exec.submit(() -> {
                    gate.acquire();
                    try {
                        return checker.check(h);
                    } finally {
                        gate.release();
                    }
                }));
            }
            List<CheckResult> all = new ArrayList<>();
            for (Future<CheckResult> f : futures) {
                try {
                    all.add(f.get());
                } catch (java.util.concurrent.ExecutionException e) {
                    throw new IOException(e.getCause());
                }
            }
            CheckResult control = all.get(0);
            List<CheckResult> results = all.subList(1, all.size());
            Map<Verdict, Long> counts = new EnumMap<>(Verdict.class);
            for (CheckResult r : results) counts.merge(r.verdict(), 1L, Long::sum);
            ScanReport report = new ScanReport(started, (System.nanoTime() - t0) / 1_000_000,
                    control, List.copyOf(results), counts);
            last.set(report);
            return report;
        }
    }

    private List<String> loadHosts() throws IOException {
        try (var in = new BufferedReader(new InputStreamReader(
                new ClassPathResource("greek-sites.txt").getInputStream(), StandardCharsets.UTF_8))) {
            return in.lines().map(String::trim)
                    .filter(l -> !l.isEmpty() && !l.startsWith("#")).toList();
        }
    }
}
