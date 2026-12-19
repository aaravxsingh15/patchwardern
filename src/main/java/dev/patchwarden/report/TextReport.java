package dev.patchwarden.report;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.ScanReport;

/** Plain text for terminals. */
public final class TextReport {

    private TextReport() {
    }

    public static String render(ScanReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("PatchWarden scan of ").append(report.target()).append('\n');
        sb.append("Verdict: ").append(report.level()).append(" (").append(report.level().label()).append(")\n");
        sb.append("Score:   ").append(report.score()).append("/100, ")
                .append(report.findings().size()).append(" finding(s) in ").append(report.filesScanned()).append(" file(s)\n\n");
        for (Finding f : report.findings()) {
            sb.append(String.format("[%-8s] %s%n", f.severity(), f.title()));
            if (f.file() != null) {
                sb.append("           at ").append(f.file()).append(f.line() > 0 ? ":" + f.line() : "").append('\n');
            }
            if (f.evidence() != null && !f.evidence().isBlank()) {
                sb.append("           > ").append(f.evidence()).append('\n');
            }
        }
        return sb.toString();
    }
}
