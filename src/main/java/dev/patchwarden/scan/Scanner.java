package dev.patchwarden.scan;

import dev.patchwarden.detect.ContributorDetector;
import dev.patchwarden.detect.DependencyDetector;
import dev.patchwarden.detect.Detector;
import dev.patchwarden.detect.ObfuscationDetector;
import dev.patchwarden.detect.ScopeMismatchDetector;
import dev.patchwarden.detect.SecretsDetector;
import dev.patchwarden.detect.SensitiveFilesDetector;
import dev.patchwarden.detect.TrojanSourceDetector;
import dev.patchwarden.detect.WorkflowDetector;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.RiskLevel;
import dev.patchwarden.model.ScanReport;
import dev.patchwarden.model.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Runs every detector over a pull request and turns the findings into a score and a verdict. */
public class Scanner {

    /** Same finding repeated in one file is reported at most this many times. */
    static final int MAX_REPEATS_PER_FILE = 3;

    private final List<Detector> detectors;

    public Scanner() {
        this(defaultDetectors());
    }

    public Scanner(List<Detector> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    public static List<Detector> defaultDetectors() {
        return List.of(
                new WorkflowDetector(),
                new DependencyDetector(),
                new ObfuscationDetector(),
                new TrojanSourceDetector(),
                new SecretsDetector(),
                new SensitiveFilesDetector(),
                new ScopeMismatchDetector(),
                new ContributorDetector());
    }

    public ScanReport scan(PullRequestContext context) {
        List<Finding> all = new ArrayList<>();
        for (Detector detector : detectors) {
            try {
                all.addAll(detector.detect(context));
            } catch (RuntimeException e) {
                all.add(new Finding(detector.id(), Severity.INFO, "Detector failed: " + e.getClass().getSimpleName(),
                        String.valueOf(e.getMessage()), null, 0, null));
            }
        }
        List<Finding> findings = dedupe(all);
        findings.sort(Comparator.comparing(Finding::severity).reversed()
                .thenComparing(f -> Objects.toString(f.file(), ""))
                .thenComparingInt(Finding::line));
        int score = score(findings);
        String target = context.number() == null
                ? context.repository()
                : context.repository() + "#" + context.number();
        return new ScanReport(target, score, level(score, findings), context.files().size(), findings);
    }

    static List<Finding> dedupe(List<Finding> findings) {
        Map<String, Integer> seen = new HashMap<>();
        List<Finding> kept = new ArrayList<>();
        for (Finding f : findings) {
            String key = f.detector() + "|" + f.title() + "|" + f.file();
            int count = seen.merge(key, 1, Integer::sum);
            if (count <= MAX_REPEATS_PER_FILE) {
                kept.add(f);
            }
        }
        return kept;
    }

    /**
     * Adds up severity weights, capped at 100. Each repeat of the same kind of finding counts for less,
     * so one noisy file cannot drown out everything else.
     */
    static int score(List<Finding> findings) {
        Map<String, Integer> repeats = new HashMap<>();
        double total = 0;
        for (Finding f : findings) {
            int n = repeats.merge(f.detector() + "|" + f.title(), 1, Integer::sum);
            total += f.severity().weight() / (double) n;
        }
        return (int) Math.min(100, Math.round(total));
    }

    static RiskLevel level(int score, List<Finding> findings) {
        boolean critical = findings.stream().anyMatch(f -> f.severity() == Severity.CRITICAL);
        if (critical || score >= 50) {
            return RiskLevel.RED;
        }
        boolean high = findings.stream().anyMatch(f -> f.severity() == Severity.HIGH);
        if (high || score >= 15) {
            return RiskLevel.YELLOW;
        }
        return RiskLevel.GREEN;
    }
}
