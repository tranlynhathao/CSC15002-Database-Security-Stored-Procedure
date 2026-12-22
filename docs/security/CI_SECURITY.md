# CI Security

Workflow: [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml). It runs on pushes to `main` and `security-hardening`, on pull requests, and on manual dispatch.

The tools were chosen so that each one covers a different gap, not to collect scanners.

| Job | Tool | Covers | Gate |
|---|---|---|---|
| `build-and-test` | Maven, JUnit 6, Testcontainers | Unit and web-security tests; **SQL Server 2022 integration tests** (permissions, TLS, audit, integrity) on an x86-64 runner, the supported platform for SQL Server containers | Any failing test |
| `secret-scan` | gitleaks 8.30.1 (digest-pinned image) | Full history and working tree, with custom rules for JDBC, Spring datasource, `sqlcmd -P` and `MSSQL_SA_PASSWORD` | Any finding; **self-test** fails unless all four custom rules fire on the seeded fixture |
| `codeql` | CodeQL `security-extended`, Java and JavaScript | Injection, crypto misuse, XSS and similar data-flow issues in application code | `scripts/sarif-gate.sh`: security-severity ≥ 7.0 or level `error` without a reviewed exception |
| `dependency-scan` | CycloneDX SBOM + OSV-Scanner 2.7.1 (checksum-verified binary) | Known vulnerabilities in every resolved runtime dependency | Any vulnerability not listed in `osv-scanner.toml` |
| `container-scan` | Trivy 0.76.2 (digest-pinned image) | OS and Java packages in the built image; Dockerfile misconfiguration (Trivy does not analyse Compose files; their settings are reviewed in DEPLOYMENT_SECURITY.md) | Fixable HIGH/CRITICAL in the image; HIGH/CRITICAL misconfiguration |

Semgrep was not added: CodeQL already covers application code with data-flow analysis, and a second SAST tool would mostly duplicate it. Dependabot (`.github/dependabot.yml`) opens weekly update PRs for Maven, GitHub Actions and Docker base images.

## Workflow hardening

- Top-level `permissions: contents: read`; only the CodeQL job adds `security-events: write` to upload SARIF.
- Every third-party action is pinned to a full commit SHA, with the version in a comment. Container images used as tools are pinned by digest, and the OSV-Scanner binary is verified against its published SHA-256.
- `actions/checkout` uses `persist-credentials: false`.
- No untrusted event fields (PR titles, branch names, commit messages) are interpolated into `run:` steps.
- The workflow uses no repository secrets. Integration tests generate their own random passwords, a certificate authority and a signing key for each run.
- `concurrency` cancels superseded runs on the same ref.

## Exceptions

Every exception lives in a file that is reviewed with the code. Nothing is suppressed in tool configuration without a record.

| File | Current entries | Rule |
|---|---|---|
| `.gitleaksignore` | none (no file). Until 2026-12-22 it listed the 19 historical findings of the coursework credential (finding F8); the published history no longer contains them | An entry would need an exact fingerprint and a reason |
| `.github/codeql/exceptions.json` | `java/potentially-weak-cryptographic-algorithm` in `PasswordService.java` (SHA-1 used only to check a legacy digest once, then replaced by Argon2id) | Must have a reason, a reviewer and an `expires` date; expired entries stop applying |
| `osv-scanner.toml` | none | Entries require a reason and `ignoreUntil` |
| `.trivyignore` | none | — |

## Actual CI runs

The runs in the table took place in this repository's earlier home, which is now private (see [Repository history](SECURITY_REVIEW.md#repository-history)). Their logs are no longer public; the commit ids are those of the same commits in the present history.

| Run | Commit | Result | Notes |
|---|---|---|---|
| 46619627247 | `ab80810` | **failure** | `build-and-test` failed: `CsrfCookieTest` saw no `XSRF-TOKEN` cookie. CI ran `WebSecurityTest` first, and its `csrf()` post-processor had replaced the CSRF repository on the cached Spring test context. Reproduced locally by forcing that order and fixed in `ed2553f`. The other 5 jobs passed |
| 46621094240 | `ed2553f` | **success**, 6/6 jobs | Details below |

First green run in the present repository: [51117443616](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/runs/51117443616) on commit `a0e5ca9`, 6/6 jobs, after the updates of 2026-12-22 ([FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md#updates-after-acceptance)).

Evidence from the logs of run 46621094240:

| Job | Observed |
|---|---|
| Build and tests | Runner image `ubuntu-24.04` (20261122.23.1), x64 JDK (`JAVA_HOME_21_X64`), Docker 28.0.4. Surefire `Tests run: 56, Failures: 0, Errors: 0, Skipped: 0`; Testcontainers started `mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04` natively; Failsafe `Tests run: 52, Failures: 0, Errors: 0, Skipped: 0`; login timing ratio 1.03 |
| gitleaks | Run 46619627247: `23 commits scanned`, `no leaks found`; self-test `positive: exit=1 rules=jdbc-sqlserver-password,mssql-sa-password-env,spring-datasource-password-default,sqlcmd-inline-password`, `negative: exit=0 findings=0` |
| CodeQL | Java `EXCEPTED 7.5 java/potentially-weak-cryptographic-algorithm …PasswordService.java`, `blocking=0`; JavaScript `blocking=0` |
| OSV-Scanner | `Scanned sbom.cdx.json file and found 61 packages`, `No issues found` |
| Trivy | `dbsec-app:ci (debian 13.8)`: 0 fixable HIGH/CRITICAL; Dockerfile misconfiguration scan ran |

## Results observed locally before the first CI run

These were run locally with the same tools and versions before the branch was pushed.

| Check | Local result |
|---|---|
| gitleaks, full history | Default rules: 0 findings (missed the credential). Custom rules: 19 historical findings, fingerprinted at the time and gone from the history since 2026-12-22 |
| gitleaks self-test | 4/4 custom rules fire, exit code 1 as expected |
| CodeQL 2.27.5 `security-extended` | Java: 1 result (the SHA-1 exception above). JavaScript: 0 |
| OSV-Scanner, baseline `pom.xml` | 90 vulnerability records (Spring Boot 3.2.5 dependency tree) |
| OSV-Scanner, hardened SBOM (61 components) | No issues found |
| Trivy image | Debian 12 base: 11 fixable HIGH/CRITICAL, so it was replaced. Debian 13 base: 0 fixable, 8 unfixed |
| Trivy config | Dockerfile: 0 misconfigurations |

On hosted x86-64 runners the whole `build-and-test` job took about 85 seconds; SQL Server started in about 30 seconds without emulation.
