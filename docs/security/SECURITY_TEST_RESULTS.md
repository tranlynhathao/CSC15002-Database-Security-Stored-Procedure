# Security Test Results

Recorded on 2026-12-01 on branch `security-hardening`. Every number here comes from an actual run; nothing was estimated.

## Environment

| Item | Value |
|---|---|
| Machine | macOS (Darwin 25.6), Apple Silicon (arm64) |
| JDK | Amazon Corretto 21.0.12 |
| Docker | OrbStack, Docker Engine 29.8.2, linux/arm64 |
| SQL Server | `mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04` (`sha256:7c29dfba…66f8`), **amd64 under Rosetta emulation** |
| Spring Boot | 4.1.3 (Spring Framework 7.0.11, Spring Security 7.1.3, Tomcat 11.0.27) |
| Testcontainers | 2.0.5 |

> **Local versus CI.** Microsoft supports SQL Server Linux containers on x86-64 hosts only. Every SQL Server result below was produced under emulation on arm64. They are useful evidence, not a supported run. The supported run is the `build-and-test` job on GitHub's x86-64 runners, which has **not run yet** because pushing the branch was left to the repository owner.

## Baseline (coursework build, commit `9016f28`)

| Check | Result |
|---|---|
| `./mvnw test` | 23 tests, 0 failures: 11 unit or mock tests (DtoValidation 6, BinaryCodec 3, SessionUtils 2) and 12 text checks on source files (Lab04ContractTest) |
| Runtime reproduction (`security/repro/baseline/reproduce.sh`) | F1, F2, F3, F4, F5, F6, F7 reproduced. Output: `security/evidence/baseline-reproduction.txt` |
| F10 in headless Chromium | Payload executed on click, `document.title` became `"2025"` (length of `sessionStorage` including the private key) |
| OSV-Scanner on `pom.xml` | 90 vulnerability records; Tomcat 10.1.20 (38) and spring-webmvc 6.1.6 (15) peak at CVSS 9.8 |
| gitleaks, default rules, full history | 0 findings: the credential was missed |
| gitleaks, custom rules, full history | 19 findings (16 `sqlcmd -P`, 3 datasource password defaults) |

## Hardened build

### Automated tests

Command: `./mvnw -B verify`. Log excerpts below are verbatim.

| Suite | Tests | Failures | Errors |
|---|---|---|---|
| Unit and web-layer (`*Test`) | **56** | 0 | 0 |
| SQL Server integration (`*IT`) | **50** | 0 | 0 |
| **Total** | **106** | 0 | 0 |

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
| `AuthenticationIT` | 9 | 27.4 (rerun after correction 6: 9/9 passed) |

**Measurements printed by the tests:**
- Argon2id (m = 19 MiB, t = 2, p = 1): hash ≈ 460–500 ms, verify ≈ 550–710 ms on this machine.
- Login timing, unknown user vs. existing account with a wrong password: 1491 ms vs. 2155 ms over six attempts each, ratio 1.44 (corrected test, real accounts, every response 401).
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
| OSV-Scanner 2.7.1 | CycloneDX SBOM, 61 runtime components | No issues found |
| Trivy 0.76.2, image | `dbsec-app:local` (distroless Java 21, Debian 13) | 0 fixable HIGH/CRITICAL; 8 unfixed (`libexpat1` ×4, `libuuid1` ×4) |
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
