package dev.patchwarden.detect;

import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Files where a small change has a big effect: binaries nobody can review, build and install scripts,
 * git hooks, and files that decide who reviews or what ships.
 */
public class SensitiveFilesDetector implements Detector {

    private static final Set<String> BUILD_SCRIPTS = Set.of(
            "makefile", "cmakelists.txt", "configure", "configure.ac", "build.rs", "setup.py", "setup.cfg",
            "build.gradle", "build.gradle.kts", "gradle-wrapper.properties", "dockerfile", "install.sh", "postinstall.js");
    private static final Set<String> GOVERNANCE = Set.of("codeowners", ".gitattributes", ".gitmodules", "dependabot.yml", "renovate.json");

    @Override
    public String id() {
        return "sensitive-files";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (file.status() == ChangeStatus.REMOVED) {
                continue;
            }
            String name = file.fileName().toLowerCase(Locale.ROOT);
            String path = file.lowerPath();

            if (file.binary() || FileKinds.hasBinaryExtension(file)) {
                boolean fixture = path.contains("test") || path.contains("fixture") || path.contains("sample");
                findings.add(new Finding(id(), Severity.HIGH,
                        fixture ? "Binary file added as a test fixture" : "Binary file added or changed",
                        fixture
                                ? "The xz-utils backdoor hid its payload inside binary \"test files\". Ask how this file was made."
                                : "Reviewers cannot read binary files. Ask how it was built, or build it in CI instead.",
                        file.path(), 0, null));
                continue;
            }
            if (BUILD_SCRIPTS.contains(name) || name.endsWith(".m4") || path.startsWith(".husky/")
                    || path.startsWith(".githooks/") || path.contains("/gradle/wrapper/")) {
                findings.add(new Finding(id(), Severity.MEDIUM, "Build or install script changed",
                        "These run on developer machines and in CI, often with more access than the code itself.",
                        file.path(), 0, null));
                continue;
            }
            if (GOVERNANCE.contains(name)) {
                findings.add(new Finding(id(), Severity.MEDIUM, "Review or packaging rules changed",
                        name.equals(".gitattributes")
                                ? "gitattributes can hide files from diffs and release archives (export-ignore, linguist-generated)."
                                : "This file decides who reviews changes or which code gets pulled in.",
                        file.path(), 0, null));
            }
        }
        return findings;
    }
}
