package dev.patchwarden.github;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.PullRequestContext;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class GitHubTest {

    @Test
    void webhookSignature() {
        byte[] body = "{\"zen\":\"hi\"}".getBytes(StandardCharsets.UTF_8);
        String header = "sha256=" + WebhookSignature.sign("s3cret", body);
        assertThat(WebhookSignature.isValid("s3cret", body, header)).isTrue();
        assertThat(WebhookSignature.isValid("wrong", body, header)).isFalse();
        assertThat(WebhookSignature.isValid("s3cret", body, null)).isFalse();
        assertThat(WebhookSignature.isValid("", body, header)).isFalse();
        // Known vector from GitHub's documentation
        assertThat(WebhookSignature.sign("It's a Secret to Everybody", "Hello, World!".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17");
    }

    @Test
    void appJwtIsSignedWithTheAppKey() throws Exception {
        KeyPair pair = rsa();
        Clock clock = Clock.fixed(Instant.parse("2026-12-19T10:00:00Z"), ZoneOffset.UTC);
        GitHubAppAuth auth = new GitHubAppAuth("https://api.github.com", "4242", pair.getPrivate(), clock);

        String[] parts = auth.createJwt().split("\\.");
        assertThat(parts).hasSize(3);
        JsonNode payload = new ObjectMapper().readTree(Base64.getUrlDecoder().decode(parts[1]));
        assertThat(payload.path("iss").asText()).isEqualTo("4242");
        assertThat(payload.path("exp").asLong() - payload.path("iat").asLong()).isEqualTo(600);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pair.getPublic());
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertThat(verifier.verify(Base64.getUrlDecoder().decode(parts[2]))).isTrue();
    }

    @Test
    void readsPkcs1KeysLikeTheOnesGitHubHandsOut() throws Exception {
        KeyPair pair = rsa();
        byte[] pkcs8 = pair.getPrivate().getEncoded();
        // For a 2048-bit key the PKCS#1 body starts after a fixed 26-byte PKCS#8 header.
        byte[] pkcs1 = Arrays.copyOfRange(pkcs8, 26, pkcs8.length);
        assertThat(GitHubAppAuth.wrapPkcs1(pkcs1)).isEqualTo(pkcs8);

        String pem = "-----BEGIN RSA PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs1)
                + "\n-----END RSA PRIVATE KEY-----\n";
        assertThat(GitHubAppAuth.parsePrivateKey(pem).getEncoded()).isEqualTo(pkcs8);
    }

    @Test
    void buildsContextFromApiResponses() throws Exception {
        ObjectMapper json = new ObjectMapper();
        JsonNode pr = json.readTree("""
                {"number": 7, "title": "Add thing", "body": "desc", "author_association": "NONE",
                 "user": {"login": "octo"}}""");
        List<JsonNode> files = List.of(
                json.readTree("{\"filename\":\"a.py\",\"status\":\"modified\",\"changes\":2,\"patch\":\"@@ -1 +1 @@\\n-x\\n+y\"}"),
                json.readTree("{\"filename\":\"blob.bin\",\"status\":\"added\",\"changes\":0}"),
                json.readTree("{\"filename\":\"huge.sql\",\"status\":\"added\",\"changes\":90000}"));
        PullRequestContext ctx = PullRequestLoader.fromJson("o/r", pr, files, Instant.parse("2020-01-01T00:00:00Z"));
        assertThat(ctx.number()).isEqualTo(7);
        assertThat(ctx.author()).isEqualTo("octo");
        assertThat(ctx.files().get(0).addedLines()).hasSize(1);
        assertThat(ctx.files().get(1).binary()).isTrue();
        assertThat(ctx.files().get(1).status()).isEqualTo(ChangeStatus.ADDED);
        assertThat(ctx.files().get(2).binary()).isFalse();
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
}
