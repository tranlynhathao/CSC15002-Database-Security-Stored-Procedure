# Security Test Results

Recorded on 2026-12-01 on branch `security-hardening`. The final local run covers code revision **`0c6e879`** (`./mvnw -B clean verify`). Every number comes from an actual run; nothing was estimated. Results apply to the revision they were produced on.

## Environment

| Item | Value |
|---|---|
| Machine | macOS (Darwin 25.6), Apple Silicon (arm64) |
| JDK | Amazon Corretto 21.0.12 |
| Docker | OrbStack, Docker Engine 29.8.2, linux/arm64 |
| SQL Server | `mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04` (`sha256:7c29dfba…66f8`), **amd64 under Rosetta emulation** |
| Spring Boot | 4.1.3 (Spring Framework 7.0.11, Spring Security 7.1.3, Tomcat 11.0.27) ; later updated to 4.2.0, see [FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md#updates-after-acceptance) |
| Testcontainers | 2.0.5 |

> **Local versus CI.** Microsoft supports SQL Server Linux containers on x86-64 hosts only. The local SQL Server results below were produced under emulation on arm64. The supported run is GitHub Actions run [46621094240](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/runs/46621094240) on commit `fbcd7d6` (ubuntu-24.04, x64): **56/56 unit and web tests and 52/52 SQL Server integration tests, 0 skipped**, with SQL Server 2022 CU20 running natively. See [CI_SECURITY.md](CI_SECURITY.md#actual-ci-runs).

## Baseline (coursework build, commit `9016f28`)

| Check | Result |
|---|---|
| `./mvnw test` | 23 tests, 0 failures: 11 unit or mock tests (DtoValidation 6, BinaryCodec 3, SessionUtils 2) and 12 text checks on source files (Lab04ContractTest) |
| Runtime reproduction (`security/repro/baseline/reproduce.sh`) | F1, F2, F3, F4, F5, F6, F7 reproduced. Output: `security/evidence/baseline-reproduction.txt` |
| F10 in headless Chromium | Payload executed on click, `document.title` became `"2025"` (length of `sessionStorage` including the private key) |
| OSV-Scanner 2.7.1 on a CycloneDX SBOM (44 runtime components, same method as the hardened scan) | 87 records = 86 unique vulnerabilities after alias merging (86 distinct CVE ids) in 12 packages; by OSV's highest score 12 critical, 32 high, 30 medium, 12 low/unscored. Largest: Tomcat 10.1.20 (38), spring-webmvc 6.1.6 (15), jackson-databind 2.15.4 (12). A scan of `pom.xml` that also resolved test scope reported 90 records |
| gitleaks, default rules, full history | 0 findings: the credential was missed |
| gitleaks, custom rules, full history | 19 findings (16 `sqlcmd -P`, 3 datasource password defaults) |

## Hardened build

### Automated tests

Command: `./mvnw -B verify`. Log excerpts below are verbatim.

| Suite | Tests | Failures | Errors |
|---|---|---|---|
| Unit and web-layer (`*Test`) | **56** | 0 | 0 |
| SQL Server integration (`*IT`) | **52** | 0 | 0 |
| **Total** | **108** | 0 | 0 |

| Class | Tests | Time (s) |
|---|---|---|
| `DtoValidationTest` | 5 | 4.1 |
| `PasswordServiceTest` | 5 | 15.8 |
| `LoginThrottleTest` | 7 | 1.5 |
| `CsrfCookieTest` | 1 | 22.8 |
| `WebSecurityTest` | 12 | 10.6 |
| `StaticSourcePolicyTest` | 6 | 1.1 |
| `IntegrityServiceTest` | 10 | 2.7 |
| `RecordSignerTest` | 8 | 0.6 |
| `RsaPublicKeysTest` | 2 | 2.3 |
| `AuditAndTransportIT` | 7 | 296.9 (includes container start-up and TLS set-up) |
| `IntegrityIT` | 9 | 84.7 |
| `AuthorizationIT` | 7 | 20.4 |
| `DatabasePermissionsIT` | 18 | 16.8 |
| `AuthenticationIT` | 9 | 27.4 |
| `LedgerDigestIT` | 2 | 58.4 (includes backup and restore) |

The per-class times above are from the earlier full run; the final run on `0c6e879` passed the same classes (56 + 52), with `LedgerDigestIT` added.

**Measurements printed by the tests:**
- Argon2id (m = 19 MiB, t = 2, p = 1): hash ≈ 460–500 ms, verify ≈ 550–710 ms on this machine.
- Login timing, unknown user vs. existing account with a wrong password (corrected test, real accounts, every response 401): ratio 1.44, 1.17 and 1.02 in three runs (final run: 48 ms vs 49 ms average once warmed up). This is a coarse check that both paths do the same work, not a proof of timing-attack resistance.
- Self-grant attempt by the runtime login: SQL Server answered *"Cannot grant, deny, or revoke permissions to sa, dbo, entity owner, information_schema, sys, or yourself."* The test then confirmed that no permission row exists and that SELECT is still denied (229).

### Demonstration against the Compose deployment

`security/demo/demo.sh`, output in `security/evidence/hardened-demo.txt`:

| # | Demonstration | Observed |
|---|---|---|
| 1–2 | Staff creates an ADMIN, lists employees, reads another lecturer's grades | 403, 403, 403. The same creation called directly in the database as `dbsec_app` → Msg 50403 |
| 3 | Runtime login reads `NHANVIEN` | Msg 229 |
| 4 | Runtime login runs `USP_COURSE_LIST` | 5 rows |
| 5 | DBA writes a ciphertext made with the public key | `"integrity":"INVALID_SIGNATURE","diemthiEncrypted":null` |
| 6 | 5 failed sign-ins, then the correct password | 401 ×5, then 429 |
| 7 | Unknown user vs. wrong password | Byte-identical 401 bodies |
| 8 | `/api/db-check` anonymous / admin; `/api/health` | 401 / 404; `{"status":"UP"}` |
| 9 | Audit trail; DBA deletes `AUDIT_LOG` | Events with actor, target, outcome, version and digest; DELETE refused (Msg 37359) |
| 10 | gitleaks self-test on the seeded fixture | 4 findings, one per custom rule, exit 1 |
| F10 | Same XSS payload in the hardened UI (headless Chromium) | Rendered as text; `exportKey` on the stored key → `InvalidAccessError` |

**Live HTTPS headers (Tomcat):**
- CSP as configured, HSTS `max-age=31536000 ; includeSubDomains`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP, `Permissions-Policy`.
- `DBSEC_SESSION`: `Path=/; Secure; HttpOnly; SameSite=Strict`.
- `XSRF-TOKEN`: `Path=/; Secure; SameSite=Strict`, cleared and reissued at login.

**Deployment checks:**
- The `backend` network is `internal=true`; the `db` service publishes no port; the app publishes `127.0.0.1:8443` only.
- The app container runs as user `65532:65532` with a read-only root filesystem, `CapDrop=[ALL]` and `no-new-privileges:true`.
- The DB container configuration has no environment variable containing a password.

### Security tooling

| Tool | Scope | Result |
|---|---|---|
| gitleaks 8.30.1 (custom config) | Full history and HEAD | Clean after the 19 historical fingerprints were recorded in `.gitleaksignore` |
| CodeQL 2.27.5, `security-extended` | Java | 1 result: `java/potentially-weak-cryptographic-algorithm` (security-severity 7.5), `PasswordService.java:67`, the legacy SHA-1 check. Reviewed exception; the gate passes with it and blocks without it (both verified) |
| CodeQL 2.27.5, `security-extended` | JavaScript (`static/`) | 0 results |
| OSV-Scanner 2.7.1 | CycloneDX SBOM, 61 runtime components (Spring Boot 4.1.3, verified from `BOOT-INF/lib` of the built jar) | 0 records |
| Trivy 0.76.2, image | `dbsec-app:rc`, image id `sha256:e01ee0efa8c01378a9687a35c905fa428c47d29360381ae13f079e2166bb2c7b` (local **arm64** build of `75439c7`; CI builds amd64, digest differs) | HIGH/CRITICAL: 0 fixable; 8 HIGH, 0 CRITICAL, all status `affected` with no fixed version: `libexpat1` 2.9.0-1~deb13u1 (CVE-2026-113351, -115506, -117610, -118370), `libuuid1` 2.41.5-0+deb13u1 (CVE-2026-76642, -78408, -78409, -78410). MEDIUM/LOW were not counted |
| Trivy 0.76.2, config | Dockerfile | 0 misconfigurations |

## Corrections made during verification

These were found by the tests or by reviewing the tests. They are recorded here because a green run that hides them would be misleading.

1. **`DENY CONTROL ON SCHEMA::dbo`** blocked every procedure (implied DENY EXECUTE). Found by the first permission probe and fixed in `30_permissions.sql`.
2. **`SP_AUDIT_WRITE` collided with the system procedure `sp_audit_write`** (Msg 4629). All procedures were renamed to `USP_*`.
3. **OSV-Scanner on `pom.xml` saw only 11 direct packages** with the Spring Boot 4 BOM and reported "no issues". The scan now uses an SBOM of the 61 resolved components.
4. **Distroless Debian 12 base** had 11 fixable HIGH/CRITICAL findings; it was replaced with Debian 13.
5. **A gitleaks rule matched a Docker secret name** (`db_sa_password: {file: …}`) in a commit. A local commit chain had hidden gitleaks' exit code behind a pipe, so that commit went in despite the finding. The rule was corrected (word boundary) and later commits check the exit code first.
6. **The login timing test compared two unknown users.** The account used for the "existing" side did not exist. It now uses three real accounts, rotated so that throttling never answers early, and asserts that every measured response is 401.
7. **CodeQL alerts did not fail CI.** A SARIF gate with expiring, reviewed exceptions was added.
8. **The CI gitleaks self-test could never have passed.** Inside the container, `--report-path /dev/stdout` wrote an empty report, so the rule list was always empty. Found by running the step locally with the pinned image. Reports now go to a mounted directory; a negative fixture and a mutation check (one rule removed, step must fail) were added.
9. **Ledger digests were never generated or verified**, and verification requires `ALLOW_SNAPSHOT_ISOLATION ON` (Msg 37498 without it). Added to the bootstrap script, along with `scripts/ledger-digest.sh` and `LedgerDigestIT`.
10. **`LedgerDigestIT` assumed the runtime login could not generate digests.** SQL Server 2022 CU20 allows it (the digest contains only block hashes). The test now asserts the actual boundary: no ledger history (229) and no verification (262).

## Ledger digest evidence (Compose deployment, synthetic data)

| Step | Result |
|---|---|
| Digest D1 generated, copy-only backup taken, audit row added, digest D2 generated | blocks 0 and 1 |
| Live database verified against D1, D2 | `Ledger verification successfully verified up to block 1.` |
| Backup restored as `QLSVNhom_rollback`, verified against D1 | `successfully verified up to block 0` |
| Same copy verified against D2 | `Msg 37368 The hash of block 1 in the database ledger does not match the hash provided in the digest for this block.` / `Msg 37392 Ledger verification failed.` |
| `scripts/ledger-digest.sh generate` then `verify` as `dbsec_migrator` | `Ledger verification successfully verified up to block 1.`, exit 0 |

## Screenshots

`docs/security/media/01`–`06` (1440 × 900 px viewport captures, synthetic data): login, verified key, verified grades, DBA-modified grade rejected, F10 payload rendered as text, administrator audit log.
11. **The CSRF cookie test depended on test order.** It passed locally and failed on the first CI run, where `WebSecurityTest` ran first and its `csrf()` post-processor changed the shared cached context. The failure was reproduced locally by forcing that order; the contexts are now isolated, and the suite passes in alphabetical, reverse and random order and on CI.
