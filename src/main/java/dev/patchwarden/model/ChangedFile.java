package dev.patchwarden.model;

import dev.patchwarden.diff.PatchParser;

import java.util.List;
import java.util.Locale;

/**
 * One file touched by a pull request.
 *
 * @param path   path in the new version (or the old one for removed files)
 * @param status what happened to the file
 * @param patch  the unified diff hunks for this file, or null when GitHub sends none (binary or too large)
 * @param binary true when the change is to a binary file
 */
public record ChangedFile(String path, ChangeStatus status, String patch, boolean binary) {

    public List<AddedLine> addedLines() {
        return PatchParser.addedLines(patch);
    }

    public String fileName() {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? path : path.substring(slash + 1);
    }

    public String lowerPath() {
        return path.toLowerCase(Locale.ROOT);
    }
}
