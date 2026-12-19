# Example diffs

Harmless diffs that copy the *shape* of real attacks, used for tests and demos.
No file here contains working malware: the "payload" in `03` only prints a message,
URLs use reserved example domains, and the AWS key is AWS's documented example key.

| File | Pattern | Real-world example |
|---|---|---|
| `01-pwn-request.patch` | `pull_request_target` + checkout of PR code + secrets | Many "pwn request" incidents, 2021–2026 |
| `02-typosquat-install-script.patch` | Typosquatted dependency, `postinstall`, new registry | npm typosquat campaigns, dependency confusion |
| `03-hidden-payload.patch` | Base64 blob decoded and executed, `curl \| bash` | Backdoored packages and loaders |
| `04-trojan-source.patch` | Bidi control characters, Cyrillic look-alike letter | CVE-2021-42574 |
| `05-docs-only.patch` | A genuine typo fix (should be green) | — |
| `06-binary-test-fixture.patch` | Binary "test file" + build macro change | xz-utils backdoor (CVE-2024-3094) |
| `07-sneaky-typo-fix.patch` | "Fix typo" title hiding secret exfiltration in CI | Common in spam/attack PR campaigns |

Try one:

```bash
java -jar target/patchwarden.jar scan-diff examples/diffs/01-pwn-request.patch
java -jar target/patchwarden.jar scan-diff examples/diffs/07-sneaky-typo-fix.patch --title "Fix typo in README"
```
