package dev.patchwarden.detect;

import dev.patchwarden.model.AddedLine;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Invisible and look-alike characters that make code read differently to a human than to a compiler
 * (CVE-2021-42574, "Trojan Source").
 */
public class TrojanSourceDetector implements Detector {

    private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{Nd}_]+");

    @Override
    public String id() {
        return "unicode";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (file.binary()) {
                continue;
            }
            boolean docs = FileKinds.isDocumentation(file);
            for (AddedLine line : file.addedLines()) {
                String text = line.text();
                if (containsBidiControl(text)) {
                    findings.add(new Finding(id(), Severity.CRITICAL, "Hidden text-direction characters",
                            "Bidirectional control characters can reorder how code is displayed, so what you review "
                                    + "is not what runs (Trojan Source).",
                            file.path(), line.lineNumber(), visible(text)));
                    continue;
                }
                if (!docs && containsZeroWidth(text, line.lineNumber())) {
                    findings.add(new Finding(id(), Severity.MEDIUM, "Invisible zero-width characters",
                            "Zero-width characters can make two identifiers that look identical actually differ.",
                            file.path(), line.lineNumber(), visible(text)));
                    continue;
                }
                if (!docs) {
                    Matcher words = WORD.matcher(text);
                    while (words.find()) {
                        if (mixesLatinWithLookalikes(words.group())) {
                            findings.add(new Finding(id(), Severity.HIGH, "Look-alike letters in an identifier",
                                    "This word mixes Latin letters with Cyrillic or Greek ones that look the same, "
                                            + "a trick to shadow real names.",
                                    file.path(), line.lineNumber(), visible(words.group())));
                            break;
                        }
                    }
                }
            }
        }
        return findings;
    }

    static boolean containsBidiControl(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069) || c == 0x200E || c == 0x200F || c == 0x061C) {
                return true;
            }
        }
        return false;
    }

    static boolean containsZeroWidth(String text, int lineNumber) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == 0x200B || c == 0x200C || c == 0x200D || c == 0x2060 || c == 0x180E) {
                return true;
            }
            if (c == 0xFEFF && !(lineNumber == 1 && i == 0)) {
                return true; // a byte-order mark is fine only at the very start of a file
            }
        }
        return false;
    }

    static boolean mixesLatinWithLookalikes(String word) {
        boolean latin = false;
        boolean other = false;
        for (int i = 0; i < word.length(); i++) {
            Character.UnicodeScript script = Character.UnicodeScript.of(word.charAt(i));
            if (script == Character.UnicodeScript.LATIN) {
                latin = true;
            } else if (script == Character.UnicodeScript.CYRILLIC || script == Character.UnicodeScript.GREEK) {
                other = true;
            }
        }
        return latin && other;
    }

    /** Shows hidden characters as U+XXXX so the report can be read. */
    static String visible(String text) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean hidden = (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E)
                    || (c >= 0x2060 && c <= 0x2069) || c == 0xFEFF || c == 0x061C || c == 0x180E;
            boolean lookalike = Character.UnicodeScript.of(c) == Character.UnicodeScript.CYRILLIC
                    || Character.UnicodeScript.of(c) == Character.UnicodeScript.GREEK;
            if (hidden || lookalike) {
                sb.append(String.format("[U+%04X]", (int) c));
            } else {
                sb.append(c);
            }
        }
        return FileKinds.trim(sb.toString());
    }
}
