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
 * Hidden payloads: encoded blobs, decode-then-execute chains, piping downloads into a shell,
 * and other ways to run code that a reviewer cannot read.
 */
public class ObfuscationDetector implements Detector {

    private static final Pattern BASE64_BLOB = Pattern.compile("[A-Za-z0-9+/]{100,}={0,2}");
    private static final Pattern LONG_TOKEN = Pattern.compile("[A-Za-z0-9+/=_\\-]{40,}");
    private static final Pattern HEX_ESCAPES = Pattern.compile("(\\\\x[0-9a-fA-F]{2}){16,}|(\\\\u[0-9a-fA-F]{4}){12,}");
    private static final Pattern CHAR_CODES = Pattern.compile("fromCharCode\\(\\s*\\d+(\\s*,\\s*\\d+){10,}|chr\\(\\d+\\)(\\s*\\+\\s*chr\\(\\d+\\)){8,}");
    private static final Pattern DECODE = Pattern.compile(
            "atob\\(|Buffer\\.from\\([^)]*['\"](base64|hex)['\"]|b64decode|base64\\.decode|base64 -d|base64 --decode"
                    + "|codecs\\.decode|bytes\\.fromhex|unhexlify|Base64\\.getDecoder|FromBase64String|zlib\\.decompress|marshal\\.loads");
    private static final Pattern EXECUTE = Pattern.compile(
            "\\beval\\s*\\(|\\bexec\\s*\\(|new Function\\s*\\(|Function\\(\\s*['\"]|child_process|execSync|spawnSync"
                    + "|os\\.system\\s*\\(|subprocess\\.(Popen|call|run|check_output)|Runtime\\.getRuntime\\(\\)\\.exec"
                    + "|ProcessBuilder|\\bIEX\\b|Invoke-Expression|\\| *(ba|z)?sh\\b|__import__\\s*\\(|pickle\\.loads|vm\\.runIn");
    private static final Pattern PIPE_TO_SHELL = Pattern.compile("(curl|wget|iwr|Invoke-WebRequest)[^|\\n]*\\|\\s*(sudo\\s+)?(ba|z|da)?sh\\b|(curl|wget)[^|\\n]*\\|\\s*(python|perl|node)");
    private static final Pattern ENCODED_POWERSHELL = Pattern.compile("(?i)powershell[^\\n]*\\s-(e|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}");

    @Override
    public String id() {
        return "obfuscation";
    }

    @Override
    public List<Finding> detect(PullRequestContext context) {
        List<Finding> findings = new ArrayList<>();
        for (ChangedFile file : context.files()) {
            if (FileKinds.isLockfile(file) || FileKinds.isGeneratedOrMinified(file) || file.binary()) {
                continue;
            }
            boolean docs = FileKinds.isDocumentation(file);
            List<AddedLine> added = file.addedLines();
            boolean fileDecodes = added.stream().anyMatch(l -> DECODE.matcher(l.text()).find());
            boolean fileExecutes = added.stream().anyMatch(l -> EXECUTE.matcher(l.text()).find());

            for (AddedLine line : added) {
                String text = line.text();
                boolean decodes = DECODE.matcher(text).find();
                boolean executes = EXECUTE.matcher(text).find();

                if (PIPE_TO_SHELL.matcher(text).find()) {
                    findings.add(finding(docs ? Severity.LOW : Severity.HIGH, "Downloads a script and runs it",
                            "Piping a download straight into a shell runs whatever the server sends that day, unreviewed.",
                            file, line));
                    continue;
                }
                if (docs) {
                    continue;
                }
                if (ENCODED_POWERSHELL.matcher(text).find()) {
                    findings.add(finding(Severity.CRITICAL, "Runs an encoded PowerShell command",
                            "Encoded commands hide what is being run from reviewers.", file, line));
                    continue;
                }
                if (decodes && executes) {
                    findings.add(finding(Severity.CRITICAL, "Decodes data and executes it",
                            "Decoding a hidden string and running it is the classic shape of a backdoor loader.",
                            file, line));
                    continue;
                }
                Matcher blob = BASE64_BLOB.matcher(text);
                if (blob.find()) {
                    Severity severity = fileDecodes && fileExecutes ? Severity.CRITICAL : Severity.MEDIUM;
                    findings.add(finding(severity, "Large encoded blob",
                            severity == Severity.CRITICAL
                                    ? "A long encoded string plus decode-and-execute calls in the same file."
                                    : "A long base64-like string that a reviewer cannot read. Ask what it contains.",
                            file, line));
                    continue;
                }
                if (HEX_ESCAPES.matcher(text).find() || CHAR_CODES.matcher(text).find()) {
                    findings.add(finding(Severity.MEDIUM, "Text hidden in escape sequences or character codes",
                            "Building strings from codes is a common way to hide URLs and commands.", file, line));
                    continue;
                }
                if (executes && !isTestFile(file)) {
                    findings.add(finding(Severity.LOW, "Runs dynamic code or shell commands",
                            "Not bad on its own, but check what input reaches it.", file, line));
                    continue;
                }
                Matcher token = LONG_TOKEN.matcher(text);
                while (token.find()) {
                    String value = token.group();
                    if (looksRandom(value)) {
                        findings.add(finding(Severity.LOW, "High-entropy string",
                                "Random-looking data in source can be a key, a hash or a hidden payload.", file, line));
                        break;
                    }
                }
            }
        }
        return findings;
    }

    private Finding finding(Severity severity, String title, String detail, ChangedFile file, AddedLine line) {
        return new Finding(id(), severity, title, detail, file.path(), line.lineNumber(), FileKinds.trim(line.text()));
    }

    private static boolean isTestFile(ChangedFile file) {
        String p = file.lowerPath();
        return p.contains("test") || p.contains("spec");
    }

    /** Shannon entropy check that ignores hex digests, which are expected in many files. */
    static boolean looksRandom(String value) {
        if (value.matches("[0-9a-fA-F]+")) {
            return false;
        }
        if (value.chars().allMatch(c -> Character.isLetter(c) || c == '_' || c == '-')) {
            return false; // long identifiers and kebab-case words
        }
        return entropy(value) > 4.5;
    }

    static double entropy(String s) {
        int[] counts = new int[128];
        int total = 0;
        for (char c : s.toCharArray()) {
            if (c < 128) {
                counts[c]++;
                total++;
            }
        }
        double result = 0;
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / total;
                result -= p * (Math.log(p) / Math.log(2));
            }
        }
        return result;
    }
}
