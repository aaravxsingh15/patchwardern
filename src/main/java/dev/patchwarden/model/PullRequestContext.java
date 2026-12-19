package dev.patchwarden.model;

import java.time.Instant;
import java.util.List;

/**
 * Everything the detectors know about a pull request.
 * Author fields may be null when scanning a plain diff file.
 */
public record PullRequestContext(
        String repository,
        Integer number,
        String title,
        String body,
        String author,
        String authorAssociation,
        Instant authorCreatedAt,
        List<ChangedFile> files) {

    public static PullRequestContext ofDiff(String name, List<ChangedFile> files) {
        return new PullRequestContext(name, null, null, null, null, null, null, files);
    }
}
