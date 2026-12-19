package dev.patchwarden.model;

import java.util.List;

/** Result of scanning one pull request or diff. */
public record ScanReport(
        String target,
        int score,
        RiskLevel level,
        int filesScanned,
        List<Finding> findings) {
}
