package dev.patchwarden.github;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Authenticates as a GitHub App: signs a short-lived JWT with the app's private key and
 * swaps it for an installation token, which is cached until shortly before it expires.
 */
public class GitHubAppAuth {

    private final String apiUrl;
    private final String appId;
    private final PrivateKey key;
    private final Clock clock;
    private final Map<Long, CachedToken> cache = new ConcurrentHashMap<>();

    public GitHubAppAuth(String apiUrl, String appId, Path privateKeyPem) throws IOException {
        this(apiUrl, appId, parsePrivateKey(Files.readString(privateKeyPem)), Clock.systemUTC());
    }

    GitHubAppAuth(String apiUrl, String appId, PrivateKey key, Clock clock) {
        this.apiUrl = apiUrl;
        this.appId = appId;
        this.key = key;
        this.clock = clock;
    }

    public String installationToken(long installationId) {
        CachedToken cached = cache.get(installationId);
        Instant now = Instant.now(clock);
        if (cached != null && cached.expiresAt().isAfter(now.plusSeconds(120))) {
            return cached.token();
        }
        String jwt = createJwt();
        GitHubClient appClient = new GitHubClient(apiUrl, () -> jwt);
        JsonNode response = appClient.send("POST", "/app/installations/" + installationId + "/access_tokens",
                GitHubClient.JSON.createObjectNode());
        String token = response.path("token").asText();
        Instant expires = Instant.parse(response.path("expires_at").asText(now.plusSeconds(3000).toString()));
        cache.put(installationId, new CachedToken(token, expires));
        return token;
    }

    String createJwt() {
        long now = Instant.now(clock).getEpochSecond();
        String header = b64("{\"alg\":\"RS256\",\"typ\":\"JWT\"}");
        // Back-date by 60s to allow for clock drift; GitHub accepts at most 10 minutes of lifetime.
        String payload = b64("{\"iat\":" + (now - 60) + ",\"exp\":" + (now + 540) + ",\"iss\":\"" + appId + "\"}");
        String signingInput = header + "." + payload;
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign GitHub App JWT", e);
        }
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** Reads the PEM key GitHub gives you (PKCS#1, "BEGIN RSA PRIVATE KEY") or a PKCS#8 one. */
    public static PrivateKey parsePrivateKey(String pem) {
        boolean pkcs1 = pem.contains("BEGIN RSA PRIVATE KEY");
        String base64 = pem.replaceAll("-----(BEGIN|END)[A-Z ]+-----", "").replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        if (pkcs1) {
            der = wrapPkcs1(der);
        }
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Not a valid RSA private key", e);
        }
    }

    /** PKCS#8 = SEQUENCE { version 0, AlgorithmIdentifier rsaEncryption, OCTET STRING pkcs1 }. */
    static byte[] wrapPkcs1(byte[] pkcs1) {
        byte[] version = {0x02, 0x01, 0x00};
        byte[] algorithm = {0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
        byte[] octet = der((byte) 0x04, pkcs1);
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        inner.writeBytes(version);
        inner.writeBytes(algorithm);
        inner.writeBytes(octet);
        return der((byte) 0x30, inner.toByteArray());
    }

    private static byte[] der(byte tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xff) {
            out.write(0x81);
            out.write(len);
        } else if (len <= 0xffff) {
            out.write(0x82);
            out.write(len >> 8);
            out.write(len);
        } else {
            out.write(0x83);
            out.write(len >> 16);
            out.write(len >> 8);
            out.write(len);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }

    private record CachedToken(String token, Instant expiresAt) {
    }
}
