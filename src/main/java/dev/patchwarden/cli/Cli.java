package dev.patchwarden.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import dev.patchwarden.diff.UnifiedDiffParser;
import dev.patchwarden.github.GitHubClient;
import dev.patchwarden.github.GitHubException;
import dev.patchwarden.github.PullRequestLoader;
import dev.patchwarden.github.ReportPublisher;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.RiskLevel;
import dev.patchwarden.model.ScanReport;
import dev.patchwarden.model.Severity;
import dev.patchwarden.report.MarkdownReport;
import dev.patchwarden.report.TextReport;
import dev.patchwarden.scan.Scanner;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Command-line interface.
 *
 * <pre>
 * patchwarden scan-diff changes.patch [--title "Fix typo"] [--format text|markdown|json] [--fail-on red|yellow|green|never]
 * git diff main | patchwarden scan-diff -
 * patchwarden scan-pr owner/repo 123 [--comment]   (reads GITHUB_TOKEN)
 * patchwarden action                               (inside a GitHub Actions job)
 * </pre>
 *
 * Exit codes: 0 below the fail-on level, 1 at or above it, 2 for usage or runtime errors.
 */
public final class Cli {

    private static final Set<String> COMMANDS = Set.of("scan-diff", "scan-pr", "action", "help", "--help", "-h", "version", "--version");
    private static final String VERSION = "0.1.0";

    private final PrintStream out;
    private final PrintStream err;
    private final Function<String, String> env;

    Cli(PrintStream out, PrintStream err, Function<String, String> env) {
        this.out = out;
        this.err = err;
        this.env = env;
    }

    public static boolean isCommand(String arg) {
        return COMMANDS.contains(arg);
    }

    public static int run(String[] args) {
        PrintStream utf8 = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        return new Cli(utf8, System.err, System::getenv).execute(args);
    }

    int execute(String[] args) {
        try {
            Options options = Options.parse(args);
            return switch (options.command) {
                case "scan-diff" -> scanDiff(options);
                case "scan-pr" -> scanPr(options);
                case "action" -> action(options);
                case "version", "--version" -> {
                    out.println("patchwarden " + VERSION);
                    yield 0;
                }
                default -> {
                    out.println(usage());
                    yield 0;
                }
            };
        } catch (IllegalArgumentException e) {
            err.println("error: " + e.getMessage());
            err.println(usage());
            return 2;
        } catch (IOException | GitHubException e) {
            err.println("error: " + e.getMessage());
            return 2;
        } catch (RuntimeException e) {
            err.println("error: " + e);
            return 2;
        }
    }

    private int scanDiff(Options o) throws IOException {
        String source = o.positional(0, "diff file (or - for standard input)");
        String diff = source.equals("-")
                ? new String(System.in.readAllBytes(), StandardCharsets.UTF_8)
                : Files.readString(Path.of(source), StandardCharsets.UTF_8);
        PullRequestContext context = new PullRequestContext(source, null, o.flags.get("title"), null, null, null, null,
                UnifiedDiffParser.parse(diff));
        ScanReport report = new Scanner().scan(context);
        print(report, o.flags.getOrDefault("format", "text"));
        return exitCode(report, o.flags.get("fail-on"));
    }

    private int scanPr(Options o) throws IOException {
        String repo = o.positional(0, "repository as owner/name");
        int number = parseNumber(o.positional(1, "pull request number"));
        String token = env.apply("GITHUB_TOKEN");
        GitHubClient client = new GitHubClient(o.flags.getOrDefault("api-url", "https://api.github.com"), () -> token);
        ScanReport report = new Scanner().scan(PullRequestLoader.load(client, repo, number));
        print(report, o.flags.getOrDefault("format", "text"));
        if (o.flags.containsKey("comment")) {
            requireToken(token);
            client.upsertComment(repo, number, MarkdownReport.render(report));
            err.println("Posted report on " + repo + "#" + number);
        }
        return exitCode(report, o.flags.get("fail-on"));
    }

    /** GitHub Action mode: reads the event, scans, comments, annotates and writes the job summary. */
    private int action(Options o) throws IOException {
        String eventPath = env.apply("GITHUB_EVENT_PATH");
        if (eventPath == null) {
            throw new IllegalArgumentException("GITHUB_EVENT_PATH is not set: the action command only works inside GitHub Actions");
        }
        JsonNode event = new ObjectMapper().readTree(Files.readString(Path.of(eventPath)));
        JsonNode pr = event.path("pull_request");
        if (pr.isMissingNode()) {
            out.println("PatchWarden: not a pull_request event, nothing to scan.");
            return 0;
        }
        String repo = event.path("repository").path("full_name").asText(env.apply("GITHUB_REPOSITORY"));
        int number = pr.path("number").asInt();
        String sha = pr.path("head").path("sha").asText(null);
        String token = firstNonBlank(env.apply("INPUT_TOKEN"), env.apply("GITHUB_TOKEN"));
        String apiUrl = firstNonBlank(env.apply("GITHUB_API_URL"), "https://api.github.com");
        String failOn = firstNonBlank(env.apply("INPUT_FAIL_ON"), o.flags.get("fail-on"), "red");
        boolean comment = !"false".equalsIgnoreCase(firstNonBlank(env.apply("INPUT_COMMENT"), "true"));

        GitHubClient client = new GitHubClient(apiUrl, () -> token);
        ScanReport report = new Scanner().scan(PullRequestLoader.load(client, repo, number));
        out.print(TextReport.render(report));

        for (Finding f : report.findings()) {
            if (f.severity().compareTo(Severity.MEDIUM) >= 0) {
                out.println(annotation(f));
            }
        }
        String markdown = MarkdownReport.render(report);
        append(env.apply("GITHUB_STEP_SUMMARY"), markdown);
        append(env.apply("GITHUB_OUTPUT"), "level=" + report.level().name().toLowerCase() + "\nscore=" + report.score() + "\n");

        if (comment) {
            try {
                client.upsertComment(repo, number, markdown);
            } catch (GitHubException e) {
                // Pull requests from forks get a read-only token under the pull_request trigger.
                out.println("::warning title=PatchWarden::Could not comment on the pull request (HTTP " + e.status()
                        + "). The report is in the job summary. For forks, see the README on pull_request_target.");
            }
        }
        return exitCode(report, failOn);
    }

    static String annotation(Finding f) {
        String level = f.severity().compareTo(Severity.HIGH) >= 0 ? "error" : "warning";
        StringBuilder sb = new StringBuilder("::").append(level).append(' ');
        List<String> props = new ArrayList<>();
        if (f.file() != null) {
            props.add("file=" + escapeProperty(f.file()));
            if (f.line() > 0) {
                props.add("line=" + f.line());
            }
        }
        props.add("title=" + escapeProperty("PatchWarden: " + f.title()));
        sb.append(String.join(",", props)).append("::").append(escapeData(f.detail()));
        return sb.toString();
    }

    private static String escapeData(String s) {
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A");
    }

    private static String escapeProperty(String s) {
        return escapeData(s).replace(":", "%3A").replace(",", "%2C");
    }

    private void print(ScanReport report, String format) throws IOException {
        switch (format) {
            case "json" -> out.println(new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsString(report));
            case "markdown", "md" -> out.print(MarkdownReport.render(report));
            case "text" -> out.print(TextReport.render(report));
            default -> throw new IllegalArgumentException("unknown format: " + format);
        }
    }

    private static int exitCode(ScanReport report, String failOnFlag) {
        RiskLevel failOn;
        try {
            failOn = ReportPublisher.parseFailOn(failOnFlag);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("--fail-on must be red, yellow, green or never");
        }
        return failOn != null && report.level().atLeast(failOn) ? 1 : 0;
    }

    private static void append(String file, String text) throws IOException {
        if (file != null && !file.isBlank()) {
            Files.writeString(Path.of(file), text + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        }
    }

    private static void requireToken(String token) {
        if (token == null || token.isBlank()) {
            throw new IllegalArgumentException("set GITHUB_TOKEN to post comments");
        }
    }

    private static int parseNumber(String s) {
        try {
            return Integer.parseInt(s.startsWith("#") ? s.substring(1) : s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not a pull request number: " + s);
        }
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    static String usage() {
        return """
                PatchWarden %s: flags risky and possibly malicious changes in pull requests.

                Usage:
                  patchwarden scan-diff <file|-> [--title TEXT] [--format text|markdown|json] [--fail-on LEVEL]
                  patchwarden scan-pr <owner/repo> <number> [--comment] [--format ...] [--fail-on LEVEL]
                  patchwarden action        run inside a GitHub Actions pull_request job
                  patchwarden               (no arguments) start the GitHub App webhook server

                LEVEL is red (default), yellow, green or never.
                Exit code 1 means the verdict reached the fail-on level.
                scan-pr and action read the token from GITHUB_TOKEN.
                """.formatted(VERSION);
    }

    /** Minimal argument parser: positionals plus --flag value / --flag. */
    static final class Options {
        final String command;
        final List<String> positionals = new ArrayList<>();
        final Map<String, String> flags = new HashMap<>();

        private Options(String command) {
            this.command = command;
        }

        static Options parse(String[] args) {
            Options o = new Options(args.length == 0 ? "help" : args[0]);
            for (int i = 1; i < args.length; i++) {
                String a = args[i];
                if (a.startsWith("--") && a.length() > 2) {
                    String name = a.substring(2);
                    int eq = name.indexOf('=');
                    if (eq >= 0) {
                        o.flags.put(name.substring(0, eq), name.substring(eq + 1));
                    } else if (!name.equals("comment") && i + 1 < args.length) {
                        o.flags.put(name, args[++i]);
                    } else {
                        o.flags.put(name, "true");
                    }
                } else {
                    o.positionals.add(a);
                }
            }
            return o;
        }

        String positional(int index, String what) {
            if (index >= positionals.size()) {
                throw new IllegalArgumentException("missing " + what);
            }
            return positionals.get(index);
        }
    }
}
