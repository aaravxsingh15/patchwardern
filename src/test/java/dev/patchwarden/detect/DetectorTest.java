package dev.patchwarden.detect;

import dev.patchwarden.TestFiles;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DetectorTest {

    @Test
    void pinnedAndFirstPartyActionsAreFine() {
        PullRequestContext pr = TestFiles.added(".github/workflows/ci.yml",
                "      - uses: actions/checkout@v4",
                "      - uses: some-org/tool@0123456789abcdef0123456789abcdef01234567");
        assertThat(new WorkflowDetector().detect(pr)).extracting(Finding::title)
                .containsExactly("CI workflow changed");
    }

    @Test
    void pullRequestTargetWithoutCheckoutIsHighNotCritical() {
        PullRequestContext pr = TestFiles.added(".github/workflows/label.yml", "on: pull_request_target");
        assertThat(new WorkflowDetector().detect(pr))
                .anyMatch(f -> f.severity() == Severity.HIGH && f.title().startsWith("Adds a pull_request_target"))
                .noneMatch(f -> f.severity() == Severity.CRITICAL);
    }

    @Test
    void typosquatCheck() {
        DependencyDetector detector = new DependencyDetector();
        assertThat(detector.lookalike("pypi", "requests")).isEmpty();
        assertThat(detector.lookalike("pypi", "reqeusts")).contains("requests");
        assertThat(detector.lookalike("pypi", "python-dateutils")).contains("python-dateutil");
        assertThat(detector.lookalike("npm", "preact")).isEmpty();
        assertThat(detector.lookalike("npm", "expresss")).contains("express");
        assertThat(detector.lookalike("npm", "totally-unrelated-name")).isEmpty();
    }

    @Test
    void readsRequirementsAndGradle() {
        List<Finding> py = new DependencyDetector().detect(TestFiles.added("requirements.txt", "flask==3.0.0", "numpi>=1.0", "# comment"));
        assertThat(py).extracting(Finding::title).containsExactly(
                "New dependency: flask",
                "Possible typosquat: \"numpi\" looks like \"numpy\"");
        List<Finding> gradle = new DependencyDetector().detect(TestFiles.added("build.gradle",
                "    implementation 'com.google.guava:guava:33.0.0-jre'"));
        assertThat(gradle).extracting(Finding::title).containsExactly("New dependency: guava");
    }

    @Test
    void hexDigestsAreNotHighEntropy() {
        assertThat(ObfuscationDetector.looksRandom("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")).isFalse();
        assertThat(ObfuscationDetector.looksRandom("this_is_just_a_really_long_identifier_name_here")).isFalse();
        assertThat(ObfuscationDetector.looksRandom("q8Zr2Lk0pXv7Ty4Wm1Ns9Bd6Hc3Jf5Ga0Ue8Ri2Oo7")).isTrue();
    }

    @Test
    void plainEvalIsOnlyLow() {
        List<Finding> findings = new ObfuscationDetector().detect(TestFiles.added("src/calc.js", "return eval(expression);"));
        assertThat(findings).singleElement().extracting(Finding::severity).isEqualTo(Severity.LOW);
    }

    @Test
    void curlPipeShInDocsIsLow() {
        List<Finding> findings = new ObfuscationDetector().detect(
                TestFiles.added("README.md", "curl -fsSL https://example.com/install.sh | sh"));
        assertThat(findings).singleElement().extracting(Finding::severity).isEqualTo(Severity.LOW);
    }

    @Test
    void unicodeTricks() {
        assertThat(TrojanSourceDetector.containsBidiControl("a‮b")).isTrue();
        assertThat(TrojanSourceDetector.containsBidiControl("plain")).isFalse();
        assertThat(TrojanSourceDetector.containsZeroWidth("﻿first", 1)).isFalse();
        assertThat(TrojanSourceDetector.containsZeroWidth("a​b", 3)).isTrue();
        assertThat(TrojanSourceDetector.mixesLatinWithLookalikes("pаypal")).isTrue();
        assertThat(TrojanSourceDetector.mixesLatinWithLookalikes("привет")).isFalse();
        assertThat(TrojanSourceDetector.visible("x‮y")).isEqualTo("x[U+202E]y");
    }

    @Test
    void secretsAreRedacted() {
        List<Finding> findings = new SecretsDetector().detect(
                TestFiles.added("app.env.example", "GITHUB=ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"));
        assertThat(findings).singleElement().satisfies(f -> {
            assertThat(f.title()).isEqualTo("GitHub token committed");
            assertThat(f.evidence()).contains("ghp_****").doesNotContain("abcdefghij");
        });
    }

    @Test
    void contributorAge() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-19T00:00:00Z"), ZoneOffset.UTC);
        PullRequestContext fresh = new PullRequestContext("r", 1, "t", null, "newbie", "FIRST_TIME_CONTRIBUTOR",
                Instant.parse("2026-12-16T00:00:00Z"), List.of());
        assertThat(new ContributorDetector(clock).detect(fresh)).extracting(Finding::severity)
                .containsExactly(Severity.HIGH, Severity.INFO);

        PullRequestContext veteran = new PullRequestContext("r", 1, "t", null, "old", "MEMBER",
                Instant.parse("2015-01-01T00:00:00Z"), List.of());
        assertThat(new ContributorDetector(clock).detect(veteran)).isEmpty();
    }

    @Test
    void extensionlessReadmeCountsAsDocs() {
        assertThat(new ScopeMismatchDetector().detect(new PullRequestContext("r", 1, "Fix typo", null, null, null, null,
                List.of(new dev.patchwarden.model.ChangedFile("README", dev.patchwarden.model.ChangeStatus.MODIFIED, "@@ -1 +1 @@\n+hi", false)))))
                .isEmpty();
    }

    @Test
    void editDistance() {
        assertThat(EditDistance.between("requests", "reqeusts")).isEqualTo(1);
        assertThat(EditDistance.between("lodash", "lodahs")).isEqualTo(1);
        assertThat(EditDistance.between("abc", "abc")).isZero();
        assertThat(EditDistance.between("kitten", "sitting")).isEqualTo(3);
    }
}
