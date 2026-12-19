package dev.patchwarden.diff;

import dev.patchwarden.model.AddedLine;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the hunks of a single file's unified diff (the "patch" GitHub returns per file). */
public final class PatchParser {

    private static final Pattern HUNK = Pattern.compile("^@@ -\\d+(?:,\\d+)? \\+(\\d+)(?:,\\d+)? @@.*");

    private PatchParser() {
    }

    /** Returns the text of removed lines (without the leading "-"). */
    public static List<String> removedLines(String patch) {
        List<String> result = new ArrayList<>();
        if (patch == null) {
            return result;
        }
        for (String raw : patch.split("\n", -1)) {
            if (raw.startsWith("-") && !raw.startsWith("---")) {
                result.add(raw.substring(1).replace("\r", ""));
            }
        }
        return result;
    }

    /** Returns the added lines with their line numbers in the new file. */
    public static List<AddedLine> addedLines(String patch) {
        List<AddedLine> result = new ArrayList<>();
        if (patch == null || patch.isEmpty()) {
            return result;
        }
        int newLine = 0;
        for (String raw : patch.split("\n", -1)) {
            String line = raw.endsWith("\r") ? raw.substring(0, raw.length() - 1) : raw;
            Matcher hunk = HUNK.matcher(line);
            if (hunk.matches()) {
                newLine = Integer.parseInt(hunk.group(1));
                continue;
            }
            if (line.startsWith("+")) {
                result.add(new AddedLine(newLine, line.substring(1)));
                newLine++;
            } else if (line.startsWith(" ")) {
                newLine++;
            }
            // "-" lines and "\ No newline at end of file" do not move the new-file counter
        }
        return result;
    }
}
