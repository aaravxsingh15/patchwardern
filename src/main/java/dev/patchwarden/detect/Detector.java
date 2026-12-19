package dev.patchwarden.detect;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;

import java.util.List;

/**
 * One kind of check. Add a new check by implementing this and registering it in
 * {@link dev.patchwarden.scan.Scanner#defaultDetectors()}.
 */
public interface Detector {

    /** Short, stable id shown in reports, for example {@code workflow}. */
    String id();

    List<Finding> detect(PullRequestContext context);
}
