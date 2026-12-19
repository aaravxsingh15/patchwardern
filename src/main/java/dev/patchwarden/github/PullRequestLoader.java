package dev.patchwarden.github;

import com.fasterxml.jackson.databind.JsonNode;
import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.PullRequestContext;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Turns GitHub API responses into a {@link PullRequestContext}. Never checks out or runs pull request code. */
public final class PullRequestLoader {

    private PullRequestLoader() {
    }

    public static PullRequestContext load(GitHubClient client, String repo, int number) {
        JsonNode pr = client.getPullRequest(repo, number);
        List<JsonNode> files = client.listPullRequestFiles(repo, number);
        String login = pr.path("user").path("login").asText(null);
        Instant createdAt = null;
        if (login != null) {
            try {
                String created = client.getUser(login).path("created_at").asText(null);
                createdAt = created == null ? null : Instant.parse(created);
            } catch (GitHubException e) {
                // Author details are nice to have; scan without them.
            }
        }
        return fromJson(repo, pr, files, createdAt);
    }

    static PullRequestContext fromJson(String repo, JsonNode pr, List<JsonNode> files, Instant authorCreatedAt) {
        List<ChangedFile> changed = new ArrayList<>();
        for (JsonNode f : files) {
            String patch = f.hasNonNull("patch") ? f.get("patch").asText() : null;
            int changes = f.path("changes").asInt(0);
            // GitHub sends no patch for binaries (changes == 0) and for very large text diffs (changes > 0).
            boolean binary = patch == null && changes == 0;
            changed.add(new ChangedFile(
                    f.path("filename").asText(),
                    ChangeStatus.fromGitHub(f.path("status").asText(null)),
                    patch,
                    binary));
        }
        return new PullRequestContext(
                repo,
                pr.path("number").asInt(),
                pr.path("title").asText(null),
                pr.path("body").asText(null),
                pr.path("user").path("login").asText(null),
                pr.path("author_association").asText(null),
                authorCreatedAt,
                changed);
    }
}
