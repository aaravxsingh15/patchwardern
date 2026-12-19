package dev.patchwarden.detect;

import dev.patchwarden.model.AddedLine;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Supply-chain checks: new dependencies, names that look like typos of popular packages,
 * install-time scripts and changes to where packages are downloaded from.
 */
public class DependencyDetector implements Detector {

    private static final Pattern NPM_DEP = Pattern.compile(
            "^\\s*\"(@?[a-z0-9][a-z0-9._\\-]*(?:/[a-z0-9._\\-]+)?)\"\\s*:\\s*\"([\\^~<>=*]|\\d|latest|git|github:|https?:|file:|npm:)");
    private static final Set<String> NPM_NON_DEP_KEYS = Set.of(
            "version", "node", "npm", "yarn", "pnpm", "name", "main", "module", "types", "license", "type");
    private static final Pattern NPM_INSTALL_SCRIPT = Pattern.compile("^\\s*\"(preinstall|install|postinstall|prepare|prepublish)\"\\s*:");
    private static final Pattern PY_REQUIREMENT = Pattern.compile("^\\s*([A-Za-z0-9][A-Za-z0-9._\\-]*)\\s*(\\[[^]]*])?\\s*([=<>!~]=?|$|;)");
    private static final Pattern PY_QUOTED_DEP = Pattern.compile("^\\s*[\"']([A-Za-z0-9][A-Za-z0-9._\\-]*)\\s*(\\[[^]]*])?\\s*([=<>!~]=?[^\"']*)?[\"']\\s*,?\\s*$");
    private static final Pattern MAVEN_ARTIFACT = Pattern.compile("<artifactId>\\s*([\\w.\\-]+)\\s*</artifactId>");
    private static final Pattern GRADLE_DEP = Pattern.compile(
            "(implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|classpath)\\s*\\(?\\s*[\"']([\\w.\\-]+):([\\w.\\-]+)");
    private static final Pattern GO_DEP = Pattern.compile("^\\s*(?:require\\s+)?([a-z0-9.\\-]+\\.[a-z]{2,}/[\\w.\\-/]+)\\s+v\\d");
    private static final Pattern REGISTRY = Pattern.compile(
            "(registry\\s*=|--index-url|--extra-index-url|index-url\\s*=|extra-index-url\\s*=|<url>https?://|\"resolved\"\\s*:\\s*\"https?://(?!registry\\.npmjs\\.org|registry\\.yarnpkg\\.com))");

    /** Real, well-known packages that happen to sit close to a popular name. */
    private static final Set<String> KNOWN_GOOD_NEIGHBOURS = Set.of(
            "preact", "mysql2", "vuex", "uid", "nest", "pg8000", "ora", "redux", "debug", "rollup", "esbuild",
            "six", "idna", "click", "rich", "httpx", "h11", "gson", "junit");

    private final Map<String, List<String>> popular = new HashMap<>();

    public DependencyDetector() {
        popular.put("npm", load("npm"));
        popular.put("pypi", load("pypi"));
        popular.put("maven", load("maven"));
    }

    @Override
    public String id() {
        return "dependencies";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            String name = file.fileName().toLowerCase(Locale.ROOT);
            String ecosystem = ecosystemOf(name);
            Set<String> previouslyDeclared = new java.util.HashSet<>();
            if (ecosystem != null) {
                for (String removed : dev.patchwarden.diff.PatchParser.removedLines(file.patch())) {
                    extractDependency(name, removed).ifPresent(previouslyDeclared::add);
                }
            }
            for (AddedLine line : file.addedLines()) {
                String text = line.text();

                if (REGISTRY.matcher(text).find() && (ecosystem != null || isRegistryConfig(name) || FileKinds.isLockfile(file))) {
                    findings.add(new Finding(id(), Severity.HIGH, "Package source changed",
                            "Pointing installs at another registry or index is how dependency-confusion attacks work. "
                                    + "Confirm the new source is one you trust.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
                if (ecosystem == null) {
                    continue;
                }
                if (name.equals("package.json") && NPM_INSTALL_SCRIPT.matcher(text).find()) {
                    findings.add(new Finding(id(), Severity.HIGH, "Adds an npm install script",
                            "preinstall/postinstall scripts run automatically on every machine that installs the package.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                    continue;
                }
                if (name.equals("setup.py") && text.contains("cmdclass")) {
                    findings.add(new Finding(id(), Severity.HIGH, "Custom setup.py install command",
                            "cmdclass overrides run arbitrary code when the package is installed.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
                if (name.equals("build.rs")) {
                    continue;
                }
                extractDependency(name, text).filter(dep -> !previouslyDeclared.contains(dep)).ifPresent(dep -> {
                    Optional<String> lookalike = lookalike(ecosystem, dep);
                    if (lookalike.isPresent()) {
                        findings.add(new Finding(id(), Severity.HIGH,
                                "Possible typosquat: \"" + dep + "\" looks like \"" + lookalike.get() + "\"",
                                "Attackers publish packages one typo away from popular ones. Check the exact name.",
                                file.path(), line.lineNumber(), FileKinds.trim(text)));
                    } else {
                        findings.add(new Finding(id(), Severity.LOW, "New dependency: " + dep,
                                "Every new dependency is code you now trust. Check that it is maintained and wanted.",
                                file.path(), line.lineNumber(), FileKinds.trim(text)));
                    }
                });
            }
        }
        return findings;
    }

    static String ecosystemOf(String fileName) {
        if (fileName.equals("package.json")) {
            return "npm";
        }
        if (fileName.startsWith("requirements") && fileName.endsWith(".txt")
                || fileName.equals("setup.py") || fileName.equals("pyproject.toml") || fileName.equals("pipfile")
                || fileName.equals("setup.cfg")) {
            return "pypi";
        }
        if (fileName.equals("pom.xml") || fileName.equals("build.gradle") || fileName.equals("build.gradle.kts")) {
            return "maven";
        }
        if (fileName.equals("go.mod")) {
            return "go";
        }
        if (fileName.equals("cargo.toml") || fileName.equals("build.rs")) {
            return "cargo";
        }
        if (fileName.equals("gemfile")) {
            return "rubygems";
        }
        return null;
    }

    private static boolean isRegistryConfig(String fileName) {
        return fileName.equals(".npmrc") || fileName.equals(".yarnrc") || fileName.equals(".yarnrc.yml")
                || fileName.equals("pip.conf") || fileName.equals("pip.ini") || fileName.equals("settings.xml")
                || fileName.equals(".pypirc");
    }

    private Optional<String> extractDependency(String fileName, String text) {
        String trimmed = text.strip();
        if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.isEmpty()) {
            return Optional.empty();
        }
        Matcher m;
        switch (fileName) {
            case "package.json" -> {
                m = NPM_DEP.matcher(text);
                if (m.find() && !NPM_NON_DEP_KEYS.contains(m.group(1))) {
                    return Optional.of(m.group(1));
                }
            }
            case "pom.xml" -> {
                m = MAVEN_ARTIFACT.matcher(text);
                if (m.find()) {
                    return Optional.of(m.group(1));
                }
            }
            case "build.gradle", "build.gradle.kts" -> {
                m = GRADLE_DEP.matcher(text);
                if (m.find()) {
                    return Optional.of(m.group(3));
                }
            }
            case "go.mod" -> {
                m = GO_DEP.matcher(text);
                if (m.find()) {
                    return Optional.of(m.group(1));
                }
            }
            case "setup.py", "pyproject.toml", "setup.cfg", "pipfile", "cargo.toml" -> {
                m = PY_QUOTED_DEP.matcher(text);
                if (m.find()) {
                    return Optional.of(m.group(1));
                }
            }
            default -> {
                if (fileName.startsWith("requirements") && !trimmed.startsWith("-")) {
                    m = PY_REQUIREMENT.matcher(text);
                    if (m.find()) {
                        return Optional.of(m.group(1));
                    }
                }
            }
        }
        return Optional.empty();
    }

    /** Returns the popular package this name is suspiciously close to, if any. */
    Optional<String> lookalike(String ecosystem, String dependency) {
        List<String> names = popular.get(ecosystem);
        if (names == null) {
            return Optional.empty();
        }
        String candidate = normalise(dependency);
        if (KNOWN_GOOD_NEIGHBOURS.contains(candidate)) {
            return Optional.empty();
        }
        for (String known : names) {
            String k = normalise(known);
            if (k.equals(candidate)) {
                return Optional.empty();
            }
        }
        for (String known : names) {
            String k = normalise(known);
            int allowed = k.length() >= 8 ? 2 : (k.length() >= 4 ? 1 : 0);
            if (allowed > 0 && Math.abs(k.length() - candidate.length()) <= allowed
                    && EditDistance.between(k, candidate) <= allowed) {
                return Optional.of(known);
            }
        }
        return Optional.empty();
    }

    private static String normalise(String name) {
        return name.toLowerCase(Locale.ROOT).replace('_', '-').replace('.', '-');
    }

    private static List<String> load(String ecosystem) {
        String resource = "/popular/" + ecosystem + ".txt";
        Set<String> names = new LinkedHashSet<>();
        try (InputStream in = DependencyDetector.class.getResourceAsStream(resource)) {
            if (in == null) {
                return List.of();
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.strip();
                if (!line.isEmpty() && !line.startsWith("#")) {
                    names.add(line);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return List.copyOf(names);
    }
}
