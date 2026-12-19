package dev.patchwarden.diff;

import dev.patchwarden.model.AddedLine;
import dev.patchwarden.model.ChangeStatus;
import dev.patchwarden.model.ChangedFile;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PatchParserTest {

    @Test
    void tracksNewFileLineNumbersAcrossHunks() {
        String patch = """
                @@ -1,3 +1,4 @@
                 one
                -two
                +TWO
                +two and a half
                 three
                @@ -20,2 +21,3 @@ def foo():
                 twenty
                +twenty-one
                 twenty-two
                """;
        List<AddedLine> added = PatchParser.addedLines(patch);
        assertThat(added).containsExactly(
                new AddedLine(2, "TWO"),
                new AddedLine(3, "two and a half"),
                new AddedLine(22, "twenty-one"));
    }

    @Test
    void handlesMissingPatch() {
        assertThat(PatchParser.addedLines(null)).isEmpty();
    }

    @Test
    void splitsGitDiffIntoFiles() {
        String diff = """
                diff --git a/src/A.java b/src/A.java
                index 1..2 100644
                --- a/src/A.java
                +++ b/src/A.java
                @@ -1,1 +1,2 @@
                 class A {}
                +// added
                diff --git a/img/logo.png b/img/logo.png
                new file mode 100644
                Binary files /dev/null and b/img/logo.png differ
                diff --git a/old.txt b/old.txt
                deleted file mode 100644
                --- a/old.txt
                +++ /dev/null
                @@ -1 +0,0 @@
                -bye
                diff --git a/x.py b/y.py
                similarity index 90%
                rename from x.py
                rename to y.py
                """;
        List<ChangedFile> files = UnifiedDiffParser.parse(diff);
        assertThat(files).extracting(ChangedFile::path).containsExactly("src/A.java", "img/logo.png", "old.txt", "y.py");
        assertThat(files.get(0).addedLines()).containsExactly(new AddedLine(2, "// added"));
        assertThat(files.get(1).binary()).isTrue();
        assertThat(files.get(1).status()).isEqualTo(ChangeStatus.ADDED);
        assertThat(files.get(2).status()).isEqualTo(ChangeStatus.REMOVED);
        assertThat(files.get(3).status()).isEqualTo(ChangeStatus.RENAMED);
    }
}
