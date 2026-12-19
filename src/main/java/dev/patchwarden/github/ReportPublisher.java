package dev.patchwarden.github;

import dev.patchwarden.model.RiskLevel;
import dev.patchwarden.model.ScanReport;
import dev.patchwarden.report.MarkdownReport;

/** Posts a scan result back to the pull request as a comment and a commit status. */
public final class ReportPublisher {

    private ReportPublisher() {
    }

    public static void publish(GitHubClient client, String repo, int number, String headSha,
                               ScanReport report, boolean comment, RiskLevel failOn) {
        if (comment) {
            client.upsertComment(repo, number, MarkdownReport.render(report));
        }
        if (headSha != null && !headSha.isBlank()) {
            boolean failed = failOn != null && report.level().atLeast(failOn);
            String description = report.level().label() + " (score " + report.score() + "/100, "
                    + report.findings().size() + " findings)";
            client.setStatus(repo, headSha, failed ? "failure" : "success", description);
        }
    }

    /** Parses "red", "yellow", "green" or "never" (returns null for never). */
    public static RiskLevel parseFailOn(String value) {
        if (value == null || value.isBlank()) {
            return RiskLevel.RED;
        }
        String v = value.trim().toUpperCase(java.util.Locale.ROOT);
        if (v.equals("NEVER") || v.equals("NONE") || v.equals("FALSE")) {
            return null;
        }
        return RiskLevel.valueOf(v);
    }
}
