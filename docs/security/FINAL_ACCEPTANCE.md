# Final Acceptance

Branch `security-hardening`, assessed 2026-12-01. The original coursework is kept at tag `coursework-baseline` (`eef4ce5`). Changes since that date are listed at the end.

Statuses: **PASS**, **PARTIAL**, **FAIL**, **BLOCKED**, **NOT RUN**. Each applies to the revision named in its evidence.

## Frozen candidate

| Item | Value |
|---|---|
| Code revision verified on CI | `ed2553f` (test-isolation fix on top of `2a048d5`) |
| CI run | 46621094240 (earlier home of the repository, no longer public), success, 6/6 jobs |
| Runtime stack | Spring Boot 4.1.3, Spring Security 7.1.3, Spring Framework 7.0.11, Tomcat 11.0.27, Jackson 3.1.8, mssql-jdbc 13.4.0.jre11, Bouncy Castle 1.87 (from `BOOT-INF/lib` of the built jar) |
| SQL Server image | `mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04@sha256:7c29dfbac885ad7519e219c7fe4aee0e67283e21a10e9c252d13b0fbde1866f8` |
| Runtime image base | `gcr.io/distroless/java21-debian13:nonroot@sha256:128bd878463537eef7771b50fecf68faace9089f654a2d233f1c4f344e6817d9` |
| Local image scanned | `dbsec-app:rc` `sha256:e01ee0efa8c01378a9687a35c905fa428c47d29360381ae13f079e2166bb2c7b` (arm64) |

## Gates

| Gate | Status | Evidence | Open items |
|---|---|---|---|
| **Credential remediation (F8)** | PASS for this project | Removed from the working tree and, since 2026-12-22, from the published history; the application runs its own SQL Server with generated secrets; configuration is externalised (`StaticSourcePolicyTest`); custom gitleaks rules with positive and negative fixtures and a mutation check run on CI. GitHub secret scanning, push protection, Dependabot alerts and security updates were enabled on 2026-12-01 and read back as enabled | The old account is on a server outside this project. Its owner has **not** confirmed that it was disabled. Steps: [DEPLOYMENT_SECURITY.md](DEPLOYMENT_SECURITY.md#exposed-coursework-credential-f8) |
| F1–F11 verification | PASS | 8 reproduced at runtime ([`baseline-reproduction.txt`](../../security/evidence/baseline-reproduction.txt)); F8, F9 and F11 confirmed from source, history and scans ([SECURITY_REVIEW.md](SECURITY_REVIEW.md)) | — |
| Remediation correctness | PARTIAL | F1–F7 and F9–F11 have regression tests passing on CI (56 + 52) and in the demo ([`hardened-demo.txt`](../../security/evidence/hardened-demo.txt)) | F8 has no test of its own beyond the secret scan and `StaticSourcePolicyTest` |
| Cryptographic trust model | PASS (documented limits) | Ed25519 signing after authorization, key outside the database, canonical length-prefixed encoding with key id, versions and external checkpoint, signed key registration, rotation, non-extractable browser keys. `RecordSignerTest`, `IntegrityServiceTest`, `IntegrityIT` | Application-host compromise, browser trusting the server's verdict, script use of keys while the page is open ([THREAT_MODEL.md](THREAT_MODEL.md#residual-risks)). Reviewed by the implementation author only |
| SQL permissions | PASS | `DatabasePermissionsIT` (18) on CI: 229 on 7 tables, 262 on DDL, no self-grant, exactly 25 procedures, no broad roles, separate migration identity; role check inside procedures when the application is bypassed | — |
| Audit integrity | PARTIAL | `AUDIT_LOG` is an append-only ledger table (Msg 37359 for `sa`); `BANGDIEM` ledger history; SQL Server Audit captures direct DBA DML; ledger digests verified from outside the database, and a restored older copy fails (`LedgerDigestIT`, Msg 37368) | Digest generation is manual; the store is a host directory, not immutable storage; audit files live on the database host |
| Local tests | PASS | `2a048d5`: 56 + 52 under emulation on arm64. `ed2553f`: 56 unit/web in alphabetical, reverse and random order | Local SQL Server ran under unsupported emulation |
| Supported x86-64 integration tests | PASS | Run 46621094240: ubuntu-24.04 x64, Docker 28.0.4, SQL Server 2022 CU20 native, Failsafe 52/52, 0 skipped | — |
| Actual CI execution | PASS | Run 46621094240 success. The earlier run 46619627247 failed on a test-order defect, which was reproduced and fixed ([CI_SECURITY.md](CI_SECURITY.md#actual-ci-runs)) | — |
| Security scanner results | PASS (with residuals) | gitleaks: 0 leaks beyond 19 fingerprinted historical findings. CodeQL: 1 reviewed exception, 0 blocking. OSV: 0 of 61 runtime components (baseline under the same method: 86 unique vulnerabilities in 12 packages). Trivy: 0 fixable HIGH/CRITICAL | 8 HIGH without upstream fix in `libexpat1`/`libuuid1` (Debian 13 base) |
| Independent review | **NOT RUN** | No reviewer independent of the implementation was available in this workflow | A human security reviewer should challenge the claims in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) before the work is presented as reviewed |
| Reproducible demo | PASS | `security/demo/demo.sh` (10 scenarios) and `scripts/ledger-digest.sh` against Compose; screenshots in `docs/security/media/` | — |
| Public repository readiness | PASS | `main` shows the hardened build and its README; gitleaks over the full history finds nothing, without exceptions | — |
| CV evidence readiness | PARTIAL | Claims map to evidence files and CI | Independent review not run; the candidate must be able to explain every control |

## Overall

**READY WITH DOCUMENTED LIMITATIONS.** The hardened build is demonstrable and verified on supported CI. An independent review is still outstanding, and the residual risks above apply.

## Updates after acceptance

Pull request numbers in entries before 2026-12-22 refer to the repository's earlier home.

| Date | Change | Verification |
|---|---|---|
| 2026-12-22 | Spring Boot 4.2.0 → 4.2.1 (Tomcat 11.0.27 → 11.0.30, fixes CVE-2026-118028) and a new digest of the Java 21 runtime image (glibc fix for CVE-2026-136270). Both were published after the review and had made the OSV-Scanner and Trivy jobs fail | CI run [51117443616](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/runs/51117443616): 56/56 unit/web and 52/52 SQL Server integration tests, OSV-Scanner no issues, Trivy 0 fixable HIGH/CRITICAL. The test job first failed with Maven Central HTTP 429 and passed on rerun |
| 2026-12-22 | The repository was published again with a history that does not contain the F8 credential ([Repository history](SECURITY_REVIEW.md#repository-history)); the earlier one is private. F8 no longer affects this project. Whether the old account on the coursework server was disabled is not confirmed. `.gitleaksignore` is removed | gitleaks with the project rules over the full history: no findings. The code on `main` is unchanged |
| 2026-12-01 | `security-hardening` merged into `main` (PRs #4, #8, #11, #12). The default branch now shows the hardened build and its README; the F8 value was no longer in any file on `main` but still in the history (resolved on 2026-12-22, above). The original coursework is kept at tag `coursework-baseline` | PR CI green on each merge; gitleaks over full history unchanged (19 fingerprinted historical findings) |
| 2026-12-01 | Dependabot PRs: #6 Maven wrapper 3.9.12 → 3.10.2 (merged); #7 Spring Boot 4.1.3 → 4.2.0 (merged; Spring Security 7.2.0, Spring Framework 7.1.0, mssql-jdbc 13.6.2, Tomcat 11.0.27 unchanged); #5 build JDK 21 → 25 (closed: the build stage stays on the runtime's Java LTS) | PR CI: 56/56 unit/web and 52/52 SQL Server integration tests, OSV-Scanner on 61 components with no issues. Two jobs first failed with Maven Central HTTP 429 and passed on rerun |

