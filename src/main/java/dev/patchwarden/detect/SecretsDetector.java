package dev.patchwarden.detect;

import dev.patchwarden.model.AddedLine;
import dev.patchwarden.model.ChangedFile;
import dev.patchwarden.model.Finding;
import dev.patchwarden.model.PullRequestContext;
import dev.patchwarden.model.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Credentials committed by mistake. The evidence in reports is always redacted. */
public class SecretsDetector implements Detector {

    private static final Map<String, Pattern> PATTERNS = new LinkedHashMap<>();

    static {
        PATTERNS.put("Private key", Pattern.compile("-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"));
        PATTERNS.put("AWS access key", Pattern.compile("\\b(AKIA|ASIA)[0-9A-Z]{16}\\b"));
        PATTERNS.put("GitHub token", Pattern.compile("\\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\\b"));
        PATTERNS.put("Slack token", Pattern.compile("\\bxox[abprs]-[A-Za-z0-9-]{10,}"));
        PATTERNS.put("Stripe live key", Pattern.compile("\\b(sk|rk)_live_[A-Za-z0-9]{20,}"));
        PATTERNS.put("Google API key", Pattern.compile("\\bAIza[0-9A-Za-z_\\-]{35}\\b"));
        PATTERNS.put("npm token", Pattern.compile("\\bnpm_[A-Za-z0-9]{36}\\b"));
        PATTERNS.put("Hard-coded credential", Pattern.compile(
                "(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)[\"']?\\s*[:=]\\s*[\"'][^\"'\\s${}]{12,}[\"']"));
    }

    @Override
    public String id() {
        return "secrets";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (FileKinds.isLockfile(file) || file.binary()) {
                continue;
            }
            for (AddedLine line : file.addedLines()) {
                for (Map.Entry<String, Pattern> entry : PATTERNS.entrySet()) {
                    Matcher m = entry.getValue().matcher(line.text());
                    if (m.find()) {
                        boolean generic = entry.getKey().equals("Hard-coded credential");
                        findings.add(new Finding(id(), generic ? Severity.MEDIUM : Severity.HIGH,
                                entry.getKey() + " committed",
                                "Secrets in git history stay there even after they are deleted. Revoke it and use a secret store.",
                                file.path(), line.lineNumber(), redact(line.text(), m.start(), m.end())));
                        break;
                    }
                }
            }
        }
        return findings;
    }

    static String redact(String text, int start, int end) {
        String secret = text.substring(start, end);
        String shown = secret.length() > 8 ? secret.substring(0, 4) + "****" : "****";
        return FileKinds.trim(text.substring(0, start) + shown + text.substring(end));
    }
}
