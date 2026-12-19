package dev.patchwarden.detect;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Context about who opened the pull request. New accounts are not bad, but they are
 * how most spam and attack campaigns arrive, so their changes deserve a closer look.
 */
public class ContributorDetector implements Detector {

    private static final Set<String> NEWCOMER = Set.of("FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "NONE");

    private final Clock clock;

    public ContributorDetector() {
        this(Clock.systemUTC());
    }

    public ContributorDetector(Clock clock) {
        this.clock = clock;
    }

    @Override
    public String id() {
        return "contributor";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        if (context.authorCreatedAt() != null) {
            long days = Duration.between(context.authorCreatedAt(), Instant.now(clock)).toDays();
            if (days < 7) {
                findings.add(new Finding(id(), Severity.HIGH, "Account is " + days + " day(s) old",
                        "Very new accounts are common in automated attack campaigns.", null, 0, context.author()));
            } else if (days < 30) {
                findings.add(new Finding(id(), Severity.MEDIUM, "Account is " + days + " days old",
                        "Recently created account.", null, 0, context.author()));
            }
        }
        if (context.authorAssociation() != null && NEWCOMER.contains(context.authorAssociation())) {
            findings.add(new Finding(id(), Severity.INFO, "First contribution to this repository",
                    "Welcome them, and give sensitive files an extra look.", null, 0, context.author()));
        }
        return findings;
    }
}
