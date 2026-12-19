package dev.patchwarden.github;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.patchwarden.report.MarkdownReport;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/** The few GitHub REST calls PatchWarden needs, on top of the JDK HTTP client. */
public class GitHubClient {

    static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_FILE_PAGES = 30; // GitHub returns at most 3000 files per pull request

    private final String apiUrl;
    private final Supplier<String> token;
    private final HttpClient http;

    public GitHubClient(String apiUrl, Supplier<String> token) {
        this.apiUrl = apiUrl.endsWith("/") ? apiUrl.substring(0, apiUrl.length() - 1) : apiUrl;
        this.token = token;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    public JsonNode getPullRequest(String repo, int number) {
        return get("/repos/" + repo + "/pulls/" + number);
    }

    public List<JsonNode> listPullRequestFiles(String repo, int number) {
        List<JsonNode> files = new ArrayList<>();
        for (int page = 1; page <= MAX_FILE_PAGES; page++) {
            JsonNode batch = get("/repos/" + repo + "/pulls/" + number + "/files?per_page=100&page=" + page);
            batch.forEach(files::add);
            if (batch.size() < 100) {
                break;
            }
        }
        return files;
    }

    public JsonNode getUser(String login) {
        return get("/users/" + login);
    }

    /** Updates PatchWarden's earlier comment on the pull request, or posts a new one. */
    public void upsertComment(String repo, int number, String body) {
        Long existing = null;
        for (int page = 1; page <= 10 && existing == null; page++) {
            JsonNode comments = get("/repos/" + repo + "/issues/" + number + "/comments?per_page=100&page=" + page);
            for (JsonNode c : comments) {
                if (c.path("body").asText("").startsWith(MarkdownReport.MARKER)) {
                    existing = c.path("id").asLong();
                    break;
                }
            }
            if (comments.size() < 100) {
                break;
            }
        }
        ObjectNode payload = JSON.createObjectNode().put("body", body);
        if (existing != null) {
            send("PATCH", "/repos/" + repo + "/issues/comments/" + existing, payload);
        } else {
            send("POST", "/repos/" + repo + "/issues/" + number + "/comments", payload);
        }
    }

    /** Sets a commit status, which shows up as a check on the pull request. */
    public void setStatus(String repo, String sha, String state, String description) {
        ObjectNode payload = JSON.createObjectNode()
                .put("state", state)
                .put("context", "PatchWarden")
                .put("description", description.length() > 140 ? description.substring(0, 140) : description);
        send("POST", "/repos/" + repo + "/statuses/" + sha, payload);
    }

    JsonNode get(String path) {
        return send("GET", path, null);
    }

    JsonNode send(String method, String path, JsonNode body) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(apiUrl + path))
                .timeout(Duration.ofSeconds(30))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "patchwarden");
        String t = token == null ? null : token.get();
        if (t != null && !t.isBlank()) {
            request.header("Authorization", "Bearer " + t);
        }
        try {
            if (body == null) {
                request.method(method, HttpRequest.BodyPublishers.noBody());
            } else {
                request.header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
            }
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 300) {
                throw new GitHubException(response.statusCode(),
                        method + " " + path + " failed with HTTP " + response.statusCode() + ": " + abbreviate(response.body()));
            }
            String text = response.body();
            return text == null || text.isBlank() ? JSON.nullNode() : JSON.readTree(text);
        } catch (IOException e) {
            throw new GitHubException(0, method + " " + path + " failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GitHubException(0, "Interrupted while calling GitHub");
        }
    }

    private static String abbreviate(String s) {
        if (s == null) {
            return "";
        }
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }
}
