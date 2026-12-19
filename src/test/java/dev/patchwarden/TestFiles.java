package dev.patchwarden;

import dev.patchwarden.diff.UnifiedDiffParser;
import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.PullRequestContext;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class TestFiles {

    private TestFiles() {
    }

    public static PullRequestContext example(String name, String title) {
        try {
            String diff = Files.readString(Path.of("examples/diffs", name), StandardCharsets.UTF_8);
            return new PullRequestContext("example", null, title, null, null, null, null, UnifiedDiffParser.parse(diff));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A pull request with one file whose added lines are the given text. */
    public static PullRequestContext added(String path, String... lines) {
        StringBuilder patch = new StringBuilder("@@ -0,0 +1," + lines.length + " @@\n");
        for (String line : lines) {
            patch.append('+').append(line).append('\n');
        }
        return new PullRequestContext("test", 1, "Add feature", null, null, null, null,
                List.of(new ChangedFile(path, ChangeStatus.MODIFIED, patch.toString(), false)));
    }
}
