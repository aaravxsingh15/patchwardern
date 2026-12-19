package dev.patchwarden.scan;

import dev.patchwarden.TestFiles;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.RiskLevel;
import dev.patchwarden.model.ScanReport;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** End-to-end: every example attack is caught, and the honest typo fix stays green. */
class ExamplesTest {

    private final Scanner scanner = new Scanner();

    private ScanReport scan(String file, String title) {
        return scanner.scan(TestFiles.example(file, title));
    }

    @Test
    void pwnRequest() {
        ScanReport report = scan("01-pwn-request.patch", "Add preview builds");
        assertThat(report.level()).isEqualTo(RiskLevel.RED);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Possible \"pwn request\" workflow",
                "Third-party action not pinned to a commit",
                "Untrusted input used inside the workflow",
                "Workflow gets write permissions",
                "Workflow now uses a secret");
    }

    @Test
    void typosquatAndInstallScript() {
        ScanReport report = scan("02-typosquat-install-script.patch", "Add HTTP client");
        assertThat(report.level()).isEqualTo(RiskLevel.RED);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Possible typosquat: \"reqeust\" looks like \"request\"",
                "Adds an npm install script",
                "Package source changed",
                "New dependency: left-pad-utils");
        assertThat(report.findings()).extracting(Finding::title)
                .as("lodash only moved lines, it is not new").doesNotContain("New dependency: lodash");
    }

    @Test
    void hiddenPayload() {
        ScanReport report = scan("03-hidden-payload.patch", "Improve telemetry");
        assertThat(report.level()).isEqualTo(RiskLevel.RED);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Decodes data and executes it",
                "Large encoded blob",
                "Downloads a script and runs it");
    }

    @Test
    void trojanSource() {
        ScanReport report = scan("04-trojan-source.patch", "Refactor auth check");
        assertThat(report.level()).isEqualTo(RiskLevel.RED);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Hidden text-direction characters",
                "Look-alike letters in an identifier");
    }

    @Test
    void honestDocsFixIsGreen() {
        ScanReport report = scan("05-docs-only.patch", "Fix typo in README");
        assertThat(report.level()).isEqualTo(RiskLevel.GREEN);
        assertThat(report.findings()).isEmpty();
    }

    @Test
    void xzStyleBinaryFixture() {
        ScanReport report = scan("06-binary-test-fixture.patch", "Add test files for corrupt archives");
        assertThat(report.level()).isEqualTo(RiskLevel.YELLOW);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Binary file added as a test fixture",
                "Build or install script changed");
    }

    @Test
    void sneakyTypoFix() {
        ScanReport report = scan("07-sneaky-typo-fix.patch", "Fix typo in README");
        assertThat(report.level()).isEqualTo(RiskLevel.RED);
        assertThat(report.findings()).extracting(Finding::title).contains(
                "Title says docs/typo, but code changed",
                "Workflow now uses a secret",
                "Workflow sends data to an outside server",
                "AWS access key committed");
    }
}
