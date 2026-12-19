package dev.patchwarden.github;

import com.fasterxml.jackson.databind.JsonNode;
import dev.patchwarden.PatchWardenProperties;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.ScanReport;
import dev.patchwarden.scan.Scanner;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.LongFunction;

/**
 * Receives pull_request webhooks, answers GitHub quickly, then scans in the background
 * and reports back on the pull request.
 */
@RestController
public class WebhookController {

    private static final Logger log = LoggerFactory.getLogger(WebhookController.class);
    private static final Set<String> SCANNED_ACTIONS = Set.of("opened", "synchronize", "reopened", "ready_for_review", "edited");

    private final PatchWardenProperties properties;
    private final Scanner scanner = new Scanner();
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final LongFunction<String> tokenForInstallation;

    public WebhookController(PatchWardenProperties properties) throws IOException {
        this.properties = properties;
        if (properties.token() != null && !properties.token().isBlank()) {
            String token = properties.token();
            this.tokenForInstallation = installation -> token;
        } else if (properties.appId() != null && properties.privateKeyPath() != null) {
            GitHubAppAuth auth = new GitHubAppAuth(properties.apiUrl(), properties.appId(), Path.of(properties.privateKeyPath()));
            this.tokenForInstallation = auth::installationToken;
        } else {
            log.warn("No GitHub token or App credentials configured: webhooks will be accepted but nothing can be posted back.");
            this.tokenForInstallation = installation -> null;
        }
        if (properties.webhookSecret() == null || properties.webhookSecret().isBlank()) {
            log.warn("patchwarden.github.webhook-secret is not set: all webhook requests will be rejected.");
        }
    }

    @PostMapping("/webhook")
    public ResponseEntity<String> receive(@RequestHeader(value = "X-GitHub-Event", required = false) String event,
                                          @RequestHeader(value = "X-Hub-Signature-256", required = false) String signature,
                                          @RequestBody byte[] payload) throws IOException {
        if (!WebhookSignature.isValid(properties.webhookSecret(), payload, signature)) {
            return ResponseEntity.status(401).body("invalid signature");
        }
        if ("ping".equals(event)) {
            return ResponseEntity.ok("pong");
        }
        if (!"pull_request".equals(event)) {
            return ResponseEntity.ok("ignored event " + event);
        }
        JsonNode json = GitHubClient.JSON.readTree(payload);
        String action = json.path("action").asText();
        if (!SCANNED_ACTIONS.contains(action)) {
            return ResponseEntity.ok("ignored action " + action);
        }
        String repo = json.path("repository").path("full_name").asText();
        int number = json.path("pull_request").path("number").asInt();
        String sha = json.path("pull_request").path("head").path("sha").asText(null);
        long installation = json.path("installation").path("id").asLong(0);

        executor.submit(() -> scanAndReport(repo, number, sha, installation));
        return ResponseEntity.accepted().body("scanning " + repo + "#" + number);
    }

    void scanAndReport(String repo, int number, String sha, long installation) {
        try {
            String token = tokenForInstallation.apply(installation);
            GitHubClient client = new GitHubClient(properties.apiUrl(), () -> token);
            PullRequestContext context = PullRequestLoader.load(client, repo, number);
            ScanReport report = scanner.scan(context);
            log.info("Scanned {}#{}: {} (score {}, {} findings)", repo, number, report.level(), report.score(), report.findings().size());
            if (token != null) {
                ReportPublisher.publish(client, repo, number, sha, report, properties.comment(),
                        ReportPublisher.parseFailOn(properties.failOn()));
            }
        } catch (RuntimeException e) {
            log.error("Scan of {}#{} failed: {}", repo, number, e.getMessage());
        }
    }

    @PreDestroy
    void shutdown() {
        executor.shutdown();
    }
}
