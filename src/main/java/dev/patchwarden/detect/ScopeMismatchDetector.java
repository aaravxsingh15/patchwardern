package dev.patchwarden.detect;

import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Flags pull requests whose title promises a harmless change (a typo, docs) while the diff
 * touches code, CI or dependencies. Attackers often hide changes behind boring titles.
 */
public class ScopeMismatchDetector implements Detector {

    private static final Pattern HARMLESS_TITLE = Pattern.compile(
            "\\b(typo|typos|docs?|documentation|readme|spelling|grammar|comment|comments|whitespace|formatting|changelog)\\b");

    @Override
    public String id() {
        return "scope";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        if (context.title() == null || !HARMLESS_TITLE.matcher(context.title().toLowerCase(Locale.ROOT)).find()) {
            return findings;
        }
        List<String> unexpected = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (!FileKinds.isDocumentation(file)) {
                unexpected.add(file.path());
            }
        }
        if (!unexpected.isEmpty()) {
            boolean risky = context.files().stream().anyMatch(f -> FileKinds.isWorkflow(f)
                    || DependencyDetector.ecosystemOf(f.fileName().toLowerCase(Locale.ROOT)) != null);
            findings.add(new Finding(id(), risky ? Severity.HIGH : Severity.MEDIUM,
                    "Title says docs/typo, but code changed",
                    "The title suggests a harmless change, yet " + unexpected.size()
                            + " non-documentation file(s) changed. Hidden changes often ride along with trivial fixes.",
                    null, 0, String.join(", ", unexpected.subList(0, Math.min(5, unexpected.size())))));
        }
        return findings;
    }
}
