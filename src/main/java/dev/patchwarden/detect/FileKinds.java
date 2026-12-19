package dev.patchwarden.detect;

import dev.patchwarden.model.ChangedFile;

import java.util.Locale;
import java.util.Set;

/** Helpers that sort files into rough groups. */
public final class FileKinds {

    private static final Set<String> LOCKFILES = Set.of(
            "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
            "cargo.lock", "go.sum", "gemfile.lock", "composer.lock", "gradle.lockfile", "uv.lock");

    private static final Set<String> DOC_EXTENSIONS = Set.of(
            "md", "markdown", "rst", "txt", "adoc", "png", "jpg", "jpeg", "gif", "svg", "webp");

    private static final Set<String> DOC_NAMES = Set.of(
            "readme", "license", "licence", "changelog", "contributing", "authors", "notice", "code_of_conduct", "security");

    private static final Set<String> BINARY_EXTENSIONS = Set.of(
            "exe", "dll", "so", "dylib", "bin", "o", "a", "lib", "obj", "class", "jar", "war", "pyc", "pyo",
            "whl", "egg", "gz", "xz", "bz2", "zst", "zip", "tar", "tgz", "7z", "rar", "wasm", "dat", "elf", "msi", "deb", "rpm");

    private FileKinds() {
    }

    public static String extension(ChangedFile file) {
        String name = file.fileName().toLowerCase(Locale.ROOT);
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1);
    }

    public static boolean isLockfile(ChangedFile file) {
        return LOCKFILES.contains(file.fileName().toLowerCase(Locale.ROOT));
    }

    public static boolean isWorkflow(ChangedFile file) {
        String p = file.lowerPath();
        return (p.startsWith(".github/workflows/") && (p.endsWith(".yml") || p.endsWith(".yaml")))
                || p.endsWith("/action.yml") || p.endsWith("/action.yaml")
                || p.equals("action.yml") || p.equals("action.yaml");
    }

    public static boolean isDocumentation(ChangedFile file) {
        String p = file.lowerPath();
        return DOC_EXTENSIONS.contains(extension(file))
                || p.startsWith("docs/") || p.contains("/docs/")
                || DOC_NAMES.stream().anyMatch(n -> file.fileName().toLowerCase(Locale.ROOT).startsWith(n));
    }

    public static boolean hasBinaryExtension(ChangedFile file) {
        return BINARY_EXTENSIONS.contains(extension(file));
    }

    /** Minified bundles and generated files make the text checks noisy. */
    public static boolean isGeneratedOrMinified(ChangedFile file) {
        String p = file.lowerPath();
        return p.endsWith(".min.js") || p.endsWith(".min.css") || p.endsWith(".map")
                || p.contains("/dist/") || p.startsWith("dist/") || p.contains("/vendor/") || p.startsWith("vendor/")
                || p.contains("node_modules/");
    }

    public static String trim(String text) {
        String t = text.strip();
        return t.length() > 160 ? t.substring(0, 157) + "..." : t;
    }
}
