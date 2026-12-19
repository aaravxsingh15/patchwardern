package dev.patchwarden.diff;

import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.ChangedFile;

import java.util.ArrayList;
import java.util.List;

/**
 * Splits the output of {@code git diff} (or a {@code .patch} file) into per-file changes,
 * so a local diff can be scanned the same way as a GitHub pull request.
 */
public final class UnifiedDiffParser {

    private UnifiedDiffParser() {
    }

    public static List<ChangedFile> parse(String diff) {
        List<ChangedFile> files = new ArrayList<>();
        if (diff == null || diff.isBlank()) {
            return files;
        }
        String[] lines = diff.replace("\r\n", "\n").split("\n", -1);

        Builder current = null;
        boolean inHunks = false;
        for (String line : lines) {
            if (line.startsWith("diff --git ")) {
                if (current != null) {
                    files.add(current.build());
                }
                current = new Builder();
                current.pathFromHeader(line);
                inHunks = false;
                continue;
            }
            if (current == null) {
                // Plain "--- / +++" diffs without a "diff --git" header
                if (line.startsWith("--- ")) {
                    current = new Builder();
                } else {
                    continue;
                }
            }
            if (!inHunks) {
                if (line.startsWith("new file mode")) {
                    current.status = ChangeStatus.ADDED;
                } else if (line.startsWith("deleted file mode")) {
                    current.status = ChangeStatus.REMOVED;
                } else if (line.startsWith("rename to ")) {
                    current.status = ChangeStatus.RENAMED;
                    current.path = line.substring("rename to ".length()).trim();
                } else if (line.startsWith("Binary files ") || line.startsWith("GIT binary patch")) {
                    current.binary = true;
                } else if (line.startsWith("--- ")) {
                    String old = stripPrefix(line.substring(4).trim());
                    if (current.path == null && !"/dev/null".equals(old)) {
                        current.path = old;
                    }
                    if ("/dev/null".equals(line.substring(4).trim())) {
                        current.status = ChangeStatus.ADDED;
                    }
                } else if (line.startsWith("+++ ")) {
                    String target = line.substring(4).trim();
                    if ("/dev/null".equals(target)) {
                        current.status = ChangeStatus.REMOVED;
                    } else {
                        current.path = stripPrefix(target);
                    }
                } else if (line.startsWith("@@")) {
                    inHunks = true;
                    current.patch.append(line).append('\n');
                }
                continue;
            }
            current.patch.append(line).append('\n');
        }
        if (current != null) {
            files.add(current.build());
        }
        return files;
    }

    private static String stripPrefix(String path) {
        int tab = path.indexOf('\t');
        if (tab >= 0) {
            path = path.substring(0, tab);
        }
        if (path.startsWith("a/") || path.startsWith("b/")) {
            return path.substring(2);
        }
        return path;
    }

    private static final class Builder {
        String path;
        ChangeStatus status = ChangeStatus.MODIFIED;
        boolean binary;
        final StringBuilder patch = new StringBuilder();

        void pathFromHeader(String header) {
            // diff --git a/foo b/foo
            int idx = header.lastIndexOf(" b/");
            if (idx > 0) {
                path = header.substring(idx + 3).trim();
            }
        }

        ChangedFile build() {
            String p = patch.isEmpty() ? null : patch.toString();
            return new ChangedFile(path == null ? "(unknown)" : path, status, p, binary);
        }
    }
}
