package dev.patchwarden.model;

/** A line added by the pull request, with its line number in the new version of the file. */
public record AddedLine(int lineNumber, String text) {
}
