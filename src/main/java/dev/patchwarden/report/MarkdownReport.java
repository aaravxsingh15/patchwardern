package dev.patchwarden.report;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.ScanReport;

/** Renders a report as a GitHub pull request comment. */
public final class MarkdownReport {

    /** Hidden marker so the bot can find and update its own comment instead of posting a new one. */
    public static final String MARKER = "<!-- patchwarden-report -->";

    private MarkdownReport() {
    }

    public static String render(ScanReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append(MARKER).append('\n');
        sb.append("## ").append(report.level().icon()).append(" PatchWarden: ").append(report.level().label()).append("\n\n");
        sb.append("**Risk score:** ").append(report.score()).append("/100 · **Files scanned:** ").append(report.filesScanned())
                .append(" · **Findings:** ").append(report.findings().size()).append("\n\n");

        if (report.findings().isEmpty()) {
            sb.append("No risky patterns found. This is a heuristic scan, so normal review still applies.\n");
            return sb.toString();
        }

        sb.append("| | Finding | Where |\n|---|---|---|\n");
        for (Finding f : report.findings()) {
            sb.append("| ").append(f.severity().icon()).append(' ').append(f.severity()).append(" | ")
                    .append(cell(f.title())).append(" | ").append(cell(where(f))).append(" |\n");
        }

        sb.append("\n<details><summary>Why each finding matters</summary>\n\n");
        for (Finding f : report.findings()) {
            sb.append("- **").append(f.title()).append("**");
            String where = where(f);
            if (!where.isEmpty()) {
                sb.append(" (").append(where).append(")");
            }
            sb.append(": ").append(f.detail());
            if (f.evidence() != null && !f.evidence().isBlank()) {
                sb.append("\n  ```\n  ").append(f.evidence().replace("```", "`\u200b``")).append("\n  ```");
            }
            sb.append('\n');
        }
        sb.append("\n</details>\n\n");
        sb.append("<sub>PatchWarden flags patterns seen in real supply-chain attacks. A flag is a reason to look closer, "
                + "not proof of bad intent.</sub>\n");
        return sb.toString();
    }

    static String where(Finding f) {
        if (f.file() == null) {
            return "";
        }
        return "`" + f.file() + (f.line() > 0 ? ":" + f.line() : "") + "`";
    }

    private static String cell(String text) {
        return text.replace("|", "\\|").replace("\n", " ");
    }
}
