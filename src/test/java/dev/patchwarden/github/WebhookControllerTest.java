package dev.patchwarden.github;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "patchwarden.github.webhook-secret=test-secret")
@AutoConfigureMockMvc
class WebhookControllerTest {

    @Autowired
    MockMvc mvc;

    @Test
    void rejectsUnsignedRequests() throws Exception {
        mvc.perform(post("/webhook").header("X-GitHub-Event", "ping").content("{}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/webhook").header("X-GitHub-Event", "ping")
                        .header("X-Hub-Signature-256", "sha256=" + "0".repeat(64)).content("{}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void answersPingAndIgnoresOtherEvents() throws Exception {
        byte[] body = "{\"zen\":\"hi\"}".getBytes(StandardCharsets.UTF_8);
        String sig = "sha256=" + WebhookSignature.sign("test-secret", body);
        mvc.perform(post("/webhook").header("X-GitHub-Event", "ping").header("X-Hub-Signature-256", sig).content(body))
                .andExpect(status().isOk()).andExpect(content().string("pong"));
        mvc.perform(post("/webhook").header("X-GitHub-Event", "issues").header("X-Hub-Signature-256", sig).content(body))
                .andExpect(status().isOk());
    }

    @Test
    void ignoresClosedPullRequests() throws Exception {
        byte[] body = "{\"action\":\"closed\",\"pull_request\":{\"number\":1}}".getBytes(StandardCharsets.UTF_8);
        String sig = "sha256=" + WebhookSignature.sign("test-secret", body);
        mvc.perform(post("/webhook").header("X-GitHub-Event", "pull_request").header("X-Hub-Signature-256", sig).content(body))
                .andExpect(status().isOk()).andExpect(content().string("ignored action closed"));
    }

    @Test
    void scansPastedDiffs() throws Exception {
        String diff = """
                diff --git a/.github/workflows/x.yml b/.github/workflows/x.yml
                --- a/.github/workflows/x.yml
                +++ b/.github/workflows/x.yml
                @@ -1 +1,2 @@
                 name: x
                +on: pull_request_target
                """;
        mvc.perform(post("/api/scan").contentType(MediaType.TEXT_PLAIN).content(diff))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.level").value("YELLOW"))
                .andExpect(jsonPath("$.findings[0].severity").value("HIGH"));
        mvc.perform(get("/")).andExpect(status().isOk()).andExpect(jsonPath("$.name").value("PatchWarden"));
    }
}
