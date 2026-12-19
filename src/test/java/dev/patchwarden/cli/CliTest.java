package dev.patchwarden.cli;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CliTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(Map<String, String> env, String... args) {
        Cli cli = new Cli(new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8), env::get);
        return cli.execute(args);
    }

    @Test
    void failsOnRedByDefault() {
        assertThat(run(Map.of(), "scan-diff", "examples/diffs/01-pwn-request.patch")).isEqualTo(1);
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("Verdict: RED").contains("pwn request");
    }

    @Test
    void passesCleanDiffAndHonoursFailOn() {
        assertThat(run(Map.of(), "scan-diff", "examples/diffs/05-docs-only.patch", "--fail-on", "green")).isEqualTo(1);
        assertThat(run(Map.of(), "scan-diff", "examples/diffs/05-docs-only.patch")).isZero();
        assertThat(run(Map.of(), "scan-diff", "examples/diffs/01-pwn-request.patch", "--fail-on=never")).isZero();
    }

    @Test
    void jsonAndMarkdownFormats() {
        run(Map.of(), "scan-diff", "examples/diffs/04-trojan-source.patch", "--format", "json");
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("\"level\" : \"RED\"");
        out.reset();
        run(Map.of(), "scan-diff", "examples/diffs/04-trojan-source.patch", "--format", "markdown");
        assertThat(out.toString(StandardCharsets.UTF_8)).startsWith("<!-- patchwarden-report -->").contains("[U+202E]");
    }

    @Test
    void usageErrorsExitWithTwo() {
        assertThat(run(Map.of(), "scan-diff")).isEqualTo(2);
        assertThat(run(Map.of(), "scan-diff", "examples/diffs/01-pwn-request.patch", "--fail-on", "purple")).isEqualTo(2);
        assertThat(run(Map.of(), "action")).isEqualTo(2);
    }

    @Test
    void actionModeSkipsNonPullRequestEvents(@TempDir Path dir) throws Exception {
        Path event = dir.resolve("event.json");
        Files.writeString(event, "{\"ref\":\"refs/heads/main\"}");
        assertThat(run(Map.of("GITHUB_EVENT_PATH", event.toString()), "action")).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("not a pull_request event");
    }

    @Test
    void annotationsAreEscaped() {
        Finding f = new Finding("x", Severity.HIGH, "Title, with: chars", "Line one\nline two", "src/a,b.js", 12, null);
        assertThat(Cli.annotation(f))
                .isEqualTo("::error file=src/a%2Cb.js,line=12,title=PatchWarden%3A Title%2C with%3A chars::Line one%0Aline two");
    }
}
