# Security Review

| | |
|---|---|
| Scope | The coursework application at commit `eef4ce5` (Spring Boot, SQL Server stored procedures, browser-side crypto) |
| Context | Team coursework, March–April 2026. Independent review and remediation, December 2026, on branch `security-hardening` |
| Method | Source review, then runtime reproduction against a disposable SQL Server with synthetic data, then remediation verified by automated tests |
| Evidence | [`security/evidence/baseline-reproduction.txt`](../../security/evidence/baseline-reproduction.txt), [`security/evidence/hardened-demo.txt`](../../security/evidence/hardened-demo.txt), [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) |

The review started from eight leads (F1–F8) raised in an earlier informal audit. Each lead was checked against code and runtime behaviour rather than accepted as stated. Three more findings (F9–F11) came up during the review.

## Severity method

Severity combines **impact** (what the attacker gains) with **attacker capability** (what they need first). Each finding states both.

| Severity | Meaning in this review |
|---|---|
| High | Breaks a stated security goal of the application (grade integrity or confidentiality, account security, authorization) for an attacker who is realistic for this system |
| Medium | A real weakness that needs a precondition or another weakness to cause the same harm |
| Low | Defence-in-depth gap with limited impact on its own |

No CVSS scores are given for application findings. F9 quotes the scores that OSV publishes for the components.

## Summary

| ID | Finding | Verdict | Severity | Status |
|---|---|---|---|---|
| F1 | Grade and salary integrity relies on a public key stored in the same database; DBA can forge records and substitute keys | Confirmed (runtime) | High | Fixed, with documented limits |
| F2 | Login reveals whether a username exists | Confirmed (runtime) | Medium | Fixed |
| F3 | Unauthenticated `/api/db-check` discloses the SQL login and database names | Confirmed (runtime) | Medium | Fixed (removed) |
| F4 | No sign-in throttling | Confirmed (runtime) | Medium | Fixed (single instance) |
| F5 | Unsalted client-side SHA-1 digest is the password (pass-the-hash) | Confirmed (runtime) | High | Fixed, legacy migration path |
| F6 | No function-level authorization; no least-privilege database identity | Confirmed (runtime) | High | Fixed |
| F7 | No CSP or security headers; private key PEM in `sessionStorage` | Confirmed | Medium | Fixed |
| F8 | SQL Server credential committed to a public repository | Confirmed (source and history) | High | Removed from tree and history; old account is its owner's to disable |
| F9 | End-of-life framework; 86 known vulnerabilities in runtime dependencies | Confirmed (OSV) | High | Fixed |
| F10 | Stored XSS through inline `onclick` string building | Confirmed (browser) | Medium | Fixed |
| F11 | App-to-database TLS configured with `trustServerCertificate=true` | Confirmed (source) | Medium | Fixed |

Two defence-in-depth observations are also recorded: H1, an unescaped `innerHTML` in the toast helper, and H2, SQL Server's default TLS 1.0/1.1 support.

---

## F1 — Cryptographic integrity of grades, salaries and public keys

**Component.** `grades.js` (`buildEncryptedGradePayload`, `decodeVerifiedGradePayload`), `NHANVIEN.PUBKEY`, `BANGDIEM.DIEMTHI`, `employees.js:186-202`.

**Workflow as built.** The lecturer's browser encrypts `{masv, mahp, manv, diemthi}` with RSA-OAEP to the lecturer's public key. That key is read from `NHANVIEN.PUBKEY` through `/api/auth/me`. After decrypting, the browser checks that the payload's identifiers match the row it is shown on.

**Root cause.**
1. Encryption provides confidentiality, not origin. Anyone holding the public key can produce a ciphertext that decrypts correctly and passes the context check. The public key sits in the same table a database administrator can write, and `/api/employees` returned it to every employee.
2. The browser trusted whatever public key the server returned. A DBA who replaces `PUBKEY` receives every grade encrypted after that point.
3. Key custody: the *creator's* browser generated a new employee's key pair and downloaded the private key (`employees.js:186-202`). Whoever creates an account can therefore decrypt that employee's salary.

**Attacker capability.** Write access to the database: a DBA, anyone holding the leaked credential (F8, if it is still valid and privileged), or a compromised backup restore.

**Reproduction.** `security/repro/baseline/reproduce.sh`:
- The DBA reads `PUBKEY`, encrypts a score of 10, and updates `BANGDIEM`. The baseline browser function, loaded from the original `grades.js`, returns `{"status":"ok","score":"10"}`.
- After the DBA replaces `PUBKEY`, `/api/auth/me` serves the attacker's key fingerprint (`bc83ebd1…`) in place of the lecturer's (`b7e5ad2f…`).

**Severity.** High. The lab's stated goal was that a DBA can neither read nor alter grades, and both goals fail.

**Remediation.**
- **Trust model.** Only the application knows who is signed in and whether that person owns the student. After the ownership check in the procedure, the application signs `(record type, key id, identity fields, version, signer, SHA-256 of ciphertext)` with **Ed25519** using a key held **outside the database**. Verification uses the application's own key ring, never a key read from the database. See [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md).
- Canonical serialization uses length-prefixed fields with a domain separator and the key id inside the signed bytes (`RecordSigner.canonical`).
- **Rollback detection.** A signature proves who wrote a version, not that it is the latest one. Each record has a monotonic version, and the application keeps the latest version in an append-only journal on the application host (`FileVersionCheckpointStore`). If the database holds an older version than the journal, verification reports `ROLLBACK_DETECTED`. A record the journal knows about but the database no longer returns is reported as `MISSING`.
- **Key registration.** Public keys are signed when registered (record type `PUBKEY`). The browser encrypts only to a key the server reports as `VERIFIED`, and the server refuses grades while the lecturer's key fails verification. Each employee generates their own key pair in their own browser; administrators never handle private keys.
- **Key rotation.** The key ring keeps retired public keys under their key ids, so historical records still verify after rotation. Removing a key id revokes trust in its records.
- Ciphertext that fails verification is not sent to the browser.

**Regression tests.** `RecordSignerTest` (8 tests), `IntegrityServiceTest` (10), and `IntegrityIT` (9) cover forgery, changed signer, version and signature, a row copied to another student or course, rollback, deletion, key substitution and signed salary. Results are in [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).

**Not protected.** Anyone who controls the application host (signing key and journal) can forge. A DBA can still delete a student together with their grades; detecting that needs a reconciliation report that does not exist yet. A whole-database restore is detected by SQL Server ledger verification only against digests stored outside the database. `scripts/ledger-digest.sh` generates and verifies them and `LedgerDigestIT` shows a restored copy failing verification (Msg 37368), but digest generation is not scheduled and the store is a host directory, not immutable storage. See [THREAT_MODEL.md](THREAT_MODEL.md).

## F2 — Username enumeration

**Root cause.** `SP_SEL_PUBLIC_ENCRYPT_NHANVIEN` raised `Username does not exist.` and `Password is incorrect.` (`database/coursework-baseline/05_stored_procedures_part_d.sql:33,44`). `AuthService.extractMessage` and `GlobalExceptionHandler` passed SQL messages through to the client.

**Reproduction.** An unknown name and a wrong password return different `message` values, both with HTTP 400.

**Severity.** Medium. It is unauthenticated and trivial, but on its own it only reveals which accounts exist; combined with F4 it enables targeted guessing.

**Remediation.**
- `USP_AUTH_GET_CREDENTIAL` returns zero rows for an unknown name, and every failure returns the same 401 body.
- Each failure path performs exactly one Argon2id verification, so timing does not reveal the account either (measured ratio 1.13 in `AuthenticationIT`).
- SQL errors are mapped by number (50400/50403/50404/50409). Any other SQL error becomes a generic 500 with a request id, and the details are logged server-side only.
- The failure reason (`unknown_user`, `bad_password`, `inactive`) is kept in the audit log. Unknown names are stored only as a SHA-256 fingerprint.

## F3 — Unauthenticated database diagnostics

**Root cause.** `DbCheckController` returned `SYSTEM_USER` and `sys.databases`, and `WebConfig` excluded it from the session interceptor.

**Reproduction.** An anonymous request returned `"loginName":"sa","accessibleDatabases":["master","model","msdb","QLSVNhom","tempdb"]` in the local reproduction.

**Severity.** Medium. It needs no login and tells an attacker which login and databases to target. This matters more given F8.

**Remediation.** The endpoint is removed; the test asserts 401 for anonymous requests and 404 for administrators. `/api/health` returns only `UP`/`DOWN`. The runtime login also has `DENY VIEW ANY DATABASE`.

## F4 — No sign-in throttling

**Reproduction.** 25 consecutive failures, then the correct password immediately returned HTTP 200.

**Severity.** Medium. It enables online guessing against accounts found through F2.

**Remediation.** `LoginThrottle` blocks for 15 minutes after 5 failures per account name or 20 per client address within 15 minutes, returning 429 with `Retry-After`.
- Names that do not exist are throttled exactly like real ones.
- While a block is active, the correct password is also refused, so the block cannot be used as an oracle.
- Blocks are temporary.

**Limits.** State is in memory and per instance. The client address is the TCP peer, so behind a proxy without trusted forwarding headers all users would share one address bucket. An attacker can deliberately keep a known account blocked; this is a deliberate trade-off between brute-force resistance and availability.

## F5 — Client-side unsalted SHA-1 as the credential

**Root cause.** The browser sent SHA-1(UTF-16LE(password)) and the procedure compared it with `MATKHAU` (`LoginRequest` accepted 40 hex characters). The digest was the credential, and it was unsalted and fast to compute.

**Reproduction.** Reading `MATKHAU` for `bellaMorgan` and sending it as `matkhauHash` signed in successfully as NV002 without the password.

**Severity.** High. Any read of the table (backup, a leaked login, a SQL read) gives every account immediately, with no cracking needed.

**Remediation.**
- The plaintext password is sent over TLS and verified on the server with Spring Security's `Argon2PasswordEncoder` (Argon2id, m = 19 MiB, t = 2, p = 1, 16-byte salt, 32-byte tag). Measured cost: about 0.5–0.7 s per hash on the development machine.
- A new password needs 12–128 characters, must not contain the username, and must not be trivially repetitive.
- **Migration.** Accounts imported from the coursework keep only `LEGACY_SHA1`. On sign-in, the server computes the digest from the typed password and compares in constant time; on a match, `USP_AUTH_UPGRADE_LEGACY_PASSWORD` stores Argon2id and clears the digest with a compare-and-swap. The old digest itself is never accepted as a password (`legacySha1AccountMigratesOnlyWithThePlaintextPassword`).

**Limit.** Digests of accounts that have not signed in since the migration can still be cracked offline. Those accounts should be reset or disabled after a deadline.

## F6 — Missing function-level authorization and database least privilege

**Root cause.**
- `EmployeeController.create` and `list` only required a session. Any employee could create employees with chosen credentials and list every username and public key.
- There was no role model. The repository defined no database principal or GRANT, so the application ran with whatever login it was given (`sa` in the reproduction).

**Reproduction.** NV001, an ordinary employee, created NV900 and listed all employees.

**Severity.** High. Any employee can give themselves a persistent second account, which defeats separation of duties.

**Remediation.**
- **Roles.** `NHANVIEN.VAITRO` has `ADMIN` (employee administration and the audit log) and `STAFF` (academic staff). These are the only roles the application's functions need.
- **Three enforcement layers.**
  - URL rules in `SecurityConfig` deny by default.
  - Administrative services use `@PreAuthorize("hasRole('ADMIN')")`.
  - Each administrative procedure checks the actor's role in the database. When the application layer is bypassed with the runtime login, `USP_EMP_CREATE` still returns 50403 and writes a `DENIED` audit row.
- **Object level.** Class, student and grade procedures check ownership against `@ACTOR`, which the application takes from the session only. A class that does not exist and a class owned by someone else get the same 403.
- **Database identities.** There are three: a sysadmin used only for bootstrap and SQL Server Audit, `dbsec_migrator` (`db_owner` of the database only), and `dbsec_app`. `dbsec_app` has EXECUTE on 25 named procedures; schema-wide DENY on SELECT, INSERT, UPDATE, DELETE, ALTER and VIEW DEFINITION; and no fixed roles. See [DATABASE_ACCESS_MODEL.md](DATABASE_ACCESS_MODEL.md).

**Found during implementation.** A first version also had `DENY CONTROL ON SCHEMA::dbo`, which implies DENY EXECUTE and silently blocked every procedure (Msg 229). The permission tests caught it, and the script documents why CONTROL is revoked rather than denied.

## F7 — Browser security headers and key storage

**Root cause.**
- No CSP, `X-Frame-Options`, `X-Content-Type-Options` or `Referrer-Policy` headers (`curl -I` in the reproduction).
- An inline `<script>` in `login.html` and 31 inline event handlers, so a CSP could not be enabled without `unsafe-inline`.
- The private key PEM was stored as a string in `sessionStorage`, where any script in the page could read it.

**Severity.** Medium. On its own it is a defence-in-depth gap; with F10 it allowed the private key to be exfiltrated.

**Remediation.**
- **Headers.** CSP `default-src 'self'; script-src 'self'; style-src 'self'; ... frame-ancestors 'none'; object-src 'none'; base-uri 'none'`, with no `unsafe-inline` or `unsafe-eval`. Also `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`, and HSTS on HTTPS.
- **Inline code removed.** All inline code and styles moved to files, and event handling uses delegated `data-*` attributes.
- **Key storage.** Private keys are now non-extractable `CryptoKey` objects in IndexedDB. A script in the page could still ask the browser to decrypt while the page is open, but it cannot export the key; the browser test returned `InvalidAccessError: key is not extractable`.
- **CSRF.** Double-submit token (`XSRF-TOKEN` cookie plus `X-XSRF-TOKEN` header), rotated at login. `SameSite=Strict` is kept as an extra layer, not as the defence.
- **Session cookie.** `Secure; HttpOnly; SameSite=Strict`, with a new session id at login. No CORS is configured, so cross-origin calls are not allowed.

## F8 — Database credential in a public repository

**Facts.**
- The SQL Server address, login name and password appeared in `README.md` and `src/main/resources/application-example.properties` from the first commit (2026-03-27) to the last coursework commit (2026-04-24), on every public branch, and stayed in the public history until 2026-12-22.
- The repository was public. GitHub secret scanning, push protection and Dependabot security updates were all disabled (read via the GitHub API on 2026-12-01).
- Gitleaks' default rules reported **none** of the 19 occurrences. The password is short and numeric, so it falls below their entropy thresholds.

**Whether the credential still works was not tested.** Testing it would mean logging in, without authorization, to a server that this project does not own.

**Severity.** High, assuming the login is valid and reachable from the network it is exposed to. The address is in 100.64.0.0/10 (carrier-grade NAT, typically a VPN overlay), which limits but does not remove exposure.

**Remediation in the repository.**
- The values are removed from the working tree and, since 2026-12-22, from the published history.
- The application uses its own SQL Server, started with Docker Compose, and no longer connects to the coursework server.
- Configuration comes from environment variables or Docker secret files, with no defaults.
- Custom gitleaks rules detect JDBC, Spring datasource, `sqlcmd -P` and `MSSQL_SA_PASSWORD` shapes. A seeded synthetic fixture proves the rules fire in CI.
- The scan covers the full history without exceptions, so any new occurrence fails.

**Left to the server's owner (not confirmed).** Disable the SQL login or change its password, and check the login history for unexpected use. Cleaning the history does not make the secret safe again, because earlier clones may still hold it. Instructions are in [DEPLOYMENT_SECURITY.md](DEPLOYMENT_SECURITY.md#exposed-coursework-credential-f8).

### Repository history

On 2026-12-22 the repository was published again and the earlier one was made private. The coursework commits were joined into one import commit, `eef4ce5`, in which `<redacted>` replaces the server address, login and password; nothing else in its files changed. The review commits follow with the same contents, dates and messages, apart from that replacement and new commit ids. Recorded evidence that names `9016f28` refers to the build now at `eef4ce5`.

## F9 — End-of-life framework and vulnerable dependencies

**Facts.** Spring Boot 3.2.5 is no longer supported. A CycloneDX SBOM of the baseline's 44 runtime components scanned with OSV-Scanner 2.7.1 gives **87 records = 86 unique vulnerabilities after alias merging (86 distinct CVE ids) in 12 packages**; by OSV's highest score, 12 critical, 32 high, 30 medium and 12 low or unscored. An earlier scan of `pom.xml`, which also resolved test-scope dependencies, reported 90 records. Affected packages include:

| Component | Records | Highest CVSS |
|---|---|---|
| Tomcat 10.1.20 | 38 | 9.8 |
| spring-webmvc 6.1.6 | 15 | 9.8 |
| jackson-databind 2.15.4 | 12 | — |
| mssql-jdbc 12.6.1 | 1 | — |

Whether any of these is exploitable through this application was **not** assessed. The finding is "known-vulnerable components", not "exploitable vulnerability".

**Remediation.**
- Spring Boot 4.1.3 at the time of the review (Spring Framework 7.0.11, Spring Security 7.1.3, Tomcat 11.0.27, Jackson 3.1.8, mssql-jdbc 13.4.0), since updated by Dependabot to 4.2.0 (Spring Framework 7.1.0, Spring Security 7.2.0, mssql-jdbc 13.6.2) and on 2026-12-22 to 4.2.1 (Spring Framework 7.1.1, Spring Security 7.2.1, Tomcat 11.0.30, mssql-jdbc 13.6.3), with the full suite and OSV-Scanner passing on CI. Also BouncyCastle 1.87.
- The same SBOM method on the hardened build (61 runtime components) reports 0. That is 86 known vulnerabilities no longer present in the dependency set; it is **not** 86 individually fixed CVEs and says nothing about vulnerabilities not yet published. Scanning `pom.xml` directly saw only 11 direct packages, which would have produced a misleading clean result, so CI scans the SBOM.
- Dependabot is configured for Maven, Actions and Docker.

## F10 — Stored XSS through inline `onclick` building

**Root cause.** `students.js` and `classes.js` built markup such as `onclick="goGrades('${encodeURIComponent(name)}')"`. `encodeURIComponent` leaves `' ( ) - ! * ~ .` unencoded, so a value can close the JavaScript string and run code. An earlier coursework commit had fixed the same pattern in `grades.js` but not in these two files.

**Attacker capability.** Writing a student or class name. In the application only the class owner can do that (self-XSS), but a DBA or anyone with database write access can.

**Reproduction (headless Chromium).**
- The DBA set `HOTEN` to a 91-character payload made only of characters that `encodeURIComponent` leaves alone.
- The lecturer's session held the private key in `sessionStorage`.
- One click on **Edit** set `document.title` to `"2025"`, which is the length of `JSON.stringify(sessionStorage)` including `LAB4_PRIVATE_KEY::NV901`.

**Severity.** Medium. It needs database write access and a click, but turns a DBA into someone who can read the lecturer's private key, and with it all of that lecturer's grades.

**Remediation.** No inline handlers anywhere, enforced by `StaticSourcePolicyTest` and the CSP. Values travel in HTML-escaped `data-*` attributes, and keys are non-extractable. In the same browser test against the hardened build, the payload opened the edit form as plain text and the title did not change.

## F11 — Certificate validation disabled on the database connection

**Root cause.** The documented JDBC URL used `encrypt=true;trustServerCertificate=true`, which encrypts the connection without checking who is on the other end. Anyone able to intercept the app-to-database path could impersonate SQL Server and capture the login.

**Severity.** Medium. It needs a network position between the application and the database.

**Remediation.** `trustServerCertificate=false` with a truststore and `hostNameInCertificate`. The server forces encryption and accepts TLS 1.2 only.
- `AuditAndTransportIT` shows that an unrelated CA is rejected (`PKIX path building failed`), that the wrong host name is rejected, and that every application session has `encrypt_option = TRUE`.
- Migrations in Compose validate the certificate as well; `sqlcmd` runs without `-C`.
- `StaticSourcePolicyTest` fails if `trustServerCertificate=true` appears in committed configuration.

## Observations

- **H1.** `showToast` inserted server messages with `innerHTML`. No input path reaching it was found, but in the baseline the messages could contain raw SQL text. It now uses `textContent`.
- **H2.** SQL Server 2022 in its default container configuration allows TLS 1.0 and 1.1 (its startup log lists `['1.0 1.1 1.2']`). The hardened configuration sets `tlsprotocols = 1.2` and `forceencryption = 1`.
- **H3.** Procedures named `SP_*` are resolved against `master` first. `SP_AUDIT_WRITE` collided with the system procedure `sp_audit_write` (Msg 4629). Hardened procedures use the `USP_` prefix.
