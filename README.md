# PatchWarden

**Flags risky and possibly malicious changes in pull requests before maintainers merge them.**

Most security scanners ask *"is this code buggy?"*. PatchWarden asks a different question:
*"is this pull request trying to sneak something in?"* It looks for the patterns behind real
supply-chain attacks such as the xz-utils backdoor, "pwn request" workflow exploits,
npm typosquats and Trojan Source, then posts a risk report on the pull request.

PatchWarden only reads the diff through the GitHub API. It never checks out or runs pull request code.

```
## 🔴 PatchWarden: High risk: review before merging
Risk score: 95/100 · Files scanned: 3 · Findings: 5

| | Finding                                   | Where                                  |
|---|-----------------------------------------|----------------------------------------|
| 🟠 HIGH   | Title says docs/typo, but code changed |                                  |
| 🟠 HIGH   | Workflow sends data to an outside server | .github/workflows/release.yml:14 |
| 🟠 HIGH   | AWS access key committed              | config/settings.py:5                    |
| 🟡 MEDIUM | CI workflow changed                   | .github/workflows/release.yml           |
| 🟡 MEDIUM | Workflow now uses a secret            | .github/workflows/release.yml:16        |
```

## What it checks

| Detector | Looks for |
|---|---|
| `workflow` | `pull_request_target` (and the critical case where it checks out PR code), third-party actions not pinned to a commit SHA, `${{ github.event.* }}` script injection, write permissions, new secret usage, CI steps that upload data |
| `dependencies` | New dependencies (npm, PyPI, Maven/Gradle, Go, Cargo), typosquats of popular packages (edit distance), `postinstall` scripts, `setup.py` `cmdclass`, registry or index changes (dependency confusion) |
| `obfuscation` | Base64 blobs, decode-then-execute chains, `curl \| bash`, encoded PowerShell, strings built from char codes or `\x` escapes, high-entropy strings |
| `unicode` | Bidirectional control characters (CVE-2021-42574), zero-width characters, identifiers mixing Latin with Cyrillic or Greek look-alikes |
| `secrets` | Private keys, AWS, GitHub, Slack, Stripe, Google and npm tokens, hard-coded passwords (always redacted in reports) |
| `sensitive-files` | Binary files (especially "test fixtures", as in xz-utils), build and install scripts, `.m4` macros, git hooks, `CODEOWNERS`, `.gitattributes` |
| `scope` | Titles like "fix typo" or "docs" on pull requests that change code, CI or dependencies |
| `contributor` | Brand-new accounts and first-time contributors (context, not blame) |

Each finding has a severity. The score adds them up (repeats count for less) and maps to a verdict:

* 🔴 **RED**: any critical finding, or a score of 50+
* 🟡 **YELLOW**: any high finding, or a score of 15+
* 🟢 **GREEN**: everything else

A flag is a reason to look closer, not proof of bad intent.

## Three ways to run it

### 1. GitHub Action (easiest)

```yaml
# .github/workflows/patchwarden.yml
name: PatchWarden
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  issues: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: aaravxsingh15/patchwardern@v0.1.0
        with:
          fail_on: red        # red | yellow | green | never
          comment: "true"
```

The action comments on the pull request, adds inline annotations for medium and higher findings,
writes the report to the job summary, and sets the `level` and `score` outputs.

**Pull requests from forks:** under the `pull_request` trigger, GitHub gives fork PRs a read-only token,
so the comment is skipped and the report stays in the job summary. Because PatchWarden never checks out
or runs pull request code, you *can* use `pull_request_target` to get comments on fork PRs, **as long as
you do not add a checkout step to that job**.

### 2. GitHub App (webhook server)

```bash
./mvnw package
export PATCHWARDEN_GITHUB_APP_ID=123456
export PATCHWARDEN_GITHUB_PRIVATE_KEY_PATH=/secrets/patchwarden.pem
export PATCHWARDEN_GITHUB_WEBHOOK_SECRET=change-me
java -jar target/patchwarden.jar          # listens on :8080, or $PORT
```

Create a GitHub App with:
* **Webhook URL:** `https://your-host/webhook`, plus the same secret
* **Permissions:** Pull requests (read), Contents (read), Issues (write), Commit statuses (write)
* **Events:** Pull request

The server checks every webhook's `X-Hub-Signature-256` signature, answers immediately, scans on a
virtual thread, then updates a single comment and sets a `PatchWarden` commit status.
For a quick setup you can use a token instead of an App: `PATCHWARDEN_GITHUB_TOKEN=...`.
A `Dockerfile` is included.

Other endpoints: `GET /` (health), `POST /api/scan` (send a unified diff as `text/plain`, get a JSON report).

### 3. Command line

```bash
./mvnw package

# scan a patch file, or your own branch before opening a PR
java -jar target/patchwarden.jar scan-diff examples/diffs/01-pwn-request.patch
git diff main | java -jar target/patchwarden.jar scan-diff - --title "My change"

# scan a public pull request (set GITHUB_TOKEN for private repos or higher rate limits)
java -jar target/patchwarden.jar scan-pr octocat/Hello-World 1

# options
--format text|markdown|json    --fail-on red|yellow|green|never    --comment (scan-pr only)
```

Exit codes: `0` below the fail-on level, `1` at or above it, `2` for errors.

## Try the examples

[`examples/diffs`](examples/diffs) has seven harmless diffs that copy the shape of real attacks:
a pwn-request workflow, a typosquat with an install script, a hidden decode-and-exec payload,
Trojan Source, an xz-style binary fixture, a "fix typo" PR that leaks secrets from CI, and one honest typo fix that stays green.

## Architecture

```
GitHub webhook / Action event / CLI
            │
            ▼
   PullRequestLoader ── GitHub REST API (diff, files, author)   or   UnifiedDiffParser (local .patch)
            │
            ▼
   PullRequestContext ──► Scanner ──► 8 Detectors ──► Findings ──► score + verdict
                                                                     │
                       MarkdownReport (PR comment) · TextReport · JSON · commit status · annotations
```

* Java 21, Spring Boot 3.5, the JDK HTTP client and Jackson. No other runtime dependencies.
* GitHub App auth is implemented directly: an RS256 JWT signed with the App key (PKCS#1 or PKCS#8), exchanged for cached installation tokens.
* 39 tests: the example attacks run end to end, plus unit tests for each detector, the diff parser, webhook signatures, JWT signing and the CLI.

## Add a detector

1. Implement `dev.patchwarden.detect.Detector` (`id()` and `detect(PullRequestContext)`).
2. Register it in `Scanner.defaultDetectors()`.
3. Add a harmless example diff and a test.

Popular-package lists for the typosquat check live in `src/main/resources/popular/` and are easy first contributions.

## Similar tools

PatchWarden stands on a lot of good work. If you need more coverage, look at
[Socket](https://socket.dev) (dependency malware), [PRevent](https://github.com/apiiro/PRevent) (malicious code in PRs),
[zizmor](https://docs.zizmor.sh) and [OpenSSF Scorecard](https://github.com/ossf/scorecard) (workflow and repo hygiene),
and [GuardDog](https://github.com/DataDog/guarddog) (malicious packages).
PatchWarden's focus is one readable report per pull request, combining workflow, supply-chain,
obfuscation, Unicode and contributor signals, with zero setup beyond a workflow file.

## Limits

* Heuristics, not proof. Expect some false positives (for example, legitimate packages one letter away from popular ones).
* It sees only the diff. It does not analyse package contents or behaviour.
* GitHub omits patches for very large files, so those are listed but not scanned line by line.

## Troubleshooting

**`Unable to establish loopback connection` on Windows:** some security software blocks the socket the
JDK HTTP client opens in the temp folder. PatchWarden switches to `~/.patchwarden` automatically. To choose
another folder, run with `-Djdk.net.unixdomain.tmpdir=C:\some\folder`.

## License

[MIT](LICENSE)
