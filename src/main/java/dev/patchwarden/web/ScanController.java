package dev.patchwarden.web;

import dev.patchwarden.diff.UnifiedDiffParser;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.ScanReport;
import dev.patchwarden.report.MarkdownReport;
import dev.patchwarden.scan.Scanner;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Small HTTP API: scan a diff you paste in, and a health check. */
@RestController
public class ScanController {

    private final Scanner scanner = new Scanner();

    @GetMapping("/")
    public Map<String, String> info() {
        return Map.of(
                "name", "PatchWarden",
                "status", "ok",
                "webhook", "POST /webhook",
                "scan", "POST /api/scan with a unified diff as text/plain");
    }

    @PostMapping(value = "/api/scan", consumes = MediaType.TEXT_PLAIN_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public ScanReport scan(@RequestBody String diff, @RequestParam(defaultValue = "pasted diff") String title) {
        return scanner.scan(new PullRequestContext("pasted diff", null, title, null, null, null, null,
                UnifiedDiffParser.parse(diff)));
    }

    @PostMapping(value = "/api/scan/markdown", consumes = MediaType.TEXT_PLAIN_VALUE, produces = MediaType.TEXT_PLAIN_VALUE)
    public String scanMarkdown(@RequestBody String diff, @RequestParam(defaultValue = "pasted diff") String title) {
        return MarkdownReport.render(scan(diff, title));
    }
}
