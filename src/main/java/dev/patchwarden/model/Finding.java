package dev.patchwarden.model;

/**
 * Something a detector noticed.
 *
 * @param detector short id of the detector that raised it
 * @param severity how serious it is
 * @param title    one-line summary
 * @param detail   why it matters
 * @param file     file path, or null when it is about the pull request as a whole
 * @param line     line in the new file, or 0 when unknown
 * @param evidence the offending text, trimmed and with secrets redacted
 */
public record Finding(
        String detector,
        Severity severity,
        String title,
        String detail,
        String file,
        int line,
        String evidence) {
}
