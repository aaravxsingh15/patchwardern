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
 * Looks at changes to GitHub Actions workflows: the most common way a pull request
 * reaches repository secrets.
 */
public class WorkflowDetector implements Detector {

    private static final Pattern USES = Pattern.compile("uses:\\s*['\"]?([\\w.\\-]+)/([\\w.\\-/]+)@([\\w.\\-/]+)");
    private static final Pattern FULL_SHA = Pattern.compile("[0-9a-f]{40}");
    private static final Pattern UNTRUSTED_INPUT = Pattern.compile(
            "\\$\\{\\{\\s*github\\.(event\\.(pull_request\\.(title|body|head\\.ref|head\\.label)"
                    + "|issue\\.(title|body)|comment\\.body|review\\.body|head_commit\\.message|commits)|head_ref)");
    private static final Pattern PR_HEAD_CHECKOUT = Pattern.compile(
            "github\\.event\\.pull_request\\.head\\.(sha|ref)|github\\.head_ref|refs/pull/");
    private static final Pattern SENDS_DATA = Pattern.compile(
            "(curl|wget|Invoke-WebRequest|iwr)\\b[^\\n]*(\\s-d\\b|--data|\\s-F\\b|--form|--upload-file|-X\\s*(POST|PUT)|--post-data|-Method\\s+Post)");
    private static final Pattern WRITE_PERMISSIONS = Pattern.compile(
            "permissions:\\s*write-all|^\\s*(contents|packages|id-token|actions|pull-requests|deployments):\\s*write");

    @Override
    public String id() {
        return "workflow";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (!FileKinds.isWorkflow(file)) {
                continue;
            }
            findings.add(new Finding(id(), Severity.MEDIUM, "CI workflow changed",
                    "Workflow changes run with repository permissions once merged, and sometimes before. "
                            + "Check what this job can reach.",
                    file.path(), 0, null));

            List<AddedLine> added = file.addedLines();
            String whole = file.patch() == null ? "" : file.patch();
            boolean addsPrTarget = added.stream().anyMatch(l -> l.text().contains("pull_request_target"));
            boolean checksOutHead = PR_HEAD_CHECKOUT.matcher(whole).find();

            for (AddedLine line : added) {
                String text = line.text();
                if (text.contains("pull_request_target")) {
                    if (checksOutHead) {
                        findings.add(new Finding(id(), Severity.CRITICAL, "Possible \"pwn request\" workflow",
                                "pull_request_target runs with secrets and write access, and this workflow also "
                                        + "checks out the pull request's own code. Anyone can then run code with your secrets.",
                                file.path(), line.lineNumber(), FileKinds.trim(text)));
                    } else {
                        findings.add(new Finding(id(), Severity.HIGH, "Adds a pull_request_target trigger",
                                "This trigger runs with secrets even for pull requests from forks. "
                                        + "It is only safe if the job never runs code from the pull request.",
                                file.path(), line.lineNumber(), FileKinds.trim(text)));
                    }
                }
                Matcher uses = USES.matcher(text);
                if (uses.find()) {
                    String owner = uses.group(1);
                    String ref = uses.group(3);
                    boolean firstParty = owner.equals("actions") || owner.equals("github");
                    if (!firstParty && !FULL_SHA.matcher(ref).matches()) {
                        findings.add(new Finding(id(), Severity.MEDIUM, "Third-party action not pinned to a commit",
                                "Tags and branches can be moved to new code after review (as in the tj-actions incident). "
                                        + "Pin third-party actions to a full commit SHA.",
                                file.path(), line.lineNumber(), FileKinds.trim(text)));
                    }
                }
                if (UNTRUSTED_INPUT.matcher(text).find()) {
                    findings.add(new Finding(id(), Severity.HIGH, "Untrusted input used inside the workflow",
                            "Titles, branch names and comments are attacker-controlled. Expanding them with ${{ }} "
                                    + "in a run step allows script injection. Pass them through an env variable instead.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
                if (WRITE_PERMISSIONS.matcher(text).find()) {
                    findings.add(new Finding(id(), Severity.MEDIUM, "Workflow gets write permissions",
                            "Broader GITHUB_TOKEN permissions give more power to anything that runs in this job.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
                if (SENDS_DATA.matcher(text).find()) {
                    findings.add(new Finding(id(), Severity.HIGH, "Workflow sends data to an outside server",
                            "Uploading from CI is how stolen tokens and secrets usually leave a repository. "
                                    + "Check what is sent and where.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
                if (text.contains("${{ secrets.") || text.contains("${{secrets.")) {
                    findings.add(new Finding(id(), Severity.MEDIUM, "Workflow now uses a secret",
                            "Make sure the secret cannot be printed or sent anywhere by code from the pull request.",
                            file.path(), line.lineNumber(), FileKinds.trim(text)));
                }
            }
            if (!addsPrTarget && checksOutHead && whole.contains("pull_request_target")) {
                findings.add(new Finding(id(), Severity.HIGH, "Checks out pull request code in a pull_request_target workflow",
                        "The trigger already existed, but this change makes the job run code from the pull request.",
                        file.path(), 0, null));
            }
        }
        return findings;
    }
}
