package dev.patchwarden;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Settings for the webhook server, read from application.properties or environment variables
 * such as PATCHWARDEN_GITHUB_WEBHOOK_SECRET.
 *
 * @param apiUrl         GitHub API base URL (change it for GitHub Enterprise Server)
 * @param appId          GitHub App id, when running as an App
 * @param privateKeyPath path to the App's private key (.pem)
 * @param token          a personal or bot token, used instead of App credentials when set
 * @param webhookSecret  secret configured on the webhook; requests without a valid signature are rejected
 * @param comment        whether to post a comment on the pull request
 * @param failOn         lowest level that marks the commit status as failed: red, yellow, green or never
 */
@ConfigurationProperties(prefix = "patchwarden.github")
public record PatchWardenProperties(
        String apiUrl,
        String appId,
        String privateKeyPath,
        String token,
        String webhookSecret,
        Boolean comment,
        String failOn) {

    public PatchWardenProperties {
        apiUrl = apiUrl == null || apiUrl.isBlank() ? "https://api.github.com" : apiUrl;
        comment = comment == null || comment;
        failOn = failOn == null || failOn.isBlank() ? "red" : failOn;
    }
}
