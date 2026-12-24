# Database Security — security review and hardening of an academic records application

[![ci](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/workflows/ci.yml?query=branch%3Amain)

A Spring Boot and SQL Server application for employee, class, student and exam-grade records. Grades and salaries are encrypted in the browser so that the database administrator cannot read them.

| | |
|---|---|
| **Original application** | Team coursework for CSC15002 Database Security, University of Science (VNU-HCM), March–April 2026. Preserved at tag [`coursework-baseline`](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/tree/coursework-baseline) (commit `eef4ce5`), with the connection details of its database server removed. |
| **Security review** | An independent security review of that coursework and its remediation, December 2026. Developed on `security-hardening` and merged into `main`. |

The review confirmed eleven weaknesses in the original build. Eight were reproduced at runtime; three were confirmed from source, history and dependency scans. It then rebuilt authentication, authorization, database access, record integrity, browser security, deployment and CI. Every fix comes with automated tests, including integration tests against a real SQL Server 2022.

> This is a learning and portfolio project. It is **not** production-ready and claims no compliance with any standard. Selected OWASP ASVS 5.0.0 requirements are used as a checklist.

## Findings and remediation

| ID | Weakness in the coursework build | Severity | Remediation |
|---|---|---|---|
| F1 | A DBA could forge grades with the public key stored next to them, and swap public keys | High | Ed25519 record signatures by a key outside the database; external version checkpoint for rollback; signed key registration |
| F2 | Login revealed whether a username exists | Medium | One generic response; constant work per attempt |
| F3 | Anonymous `/api/db-check` disclosed the SQL login and databases | Medium | Removed; minimal health endpoint |
| F4 | No sign-in throttling | Medium | Per-account and per-address temporary blocks |
| F5 | The client-side SHA-1 digest *was* the password (pass-the-hash) | High | Server-side Argon2id; legacy accounts migrate at next sign-in |
| F6 | Any employee could create employees; no database least privilege | High | ADMIN/STAFF roles checked in three layers; runtime login limited to EXECUTE on 25 procedures |
| F7 | No CSP or security headers; private key PEM in `sessionStorage` | Medium | Strict CSP, no inline code; non-extractable keys in IndexedDB; CSRF tokens |
| F8 | SQL Server credential committed to the public repository | High | Removed from the code and from the published history, externalised, custom secret scanning. The application runs on its own database with generated secrets |
| F9 | End-of-life Spring Boot 3.2.5; 86 known vulnerabilities (87 OSV records) in 12 runtime packages | High | Spring Boot 4.2.1 (kept current by Dependabot); 0 known vulnerabilities in the 61 resolved runtime components (OSV, same SBOM method) |
| F10 | Stored XSS through inline `onclick` building, which could read the private key | Medium | No inline handlers; data attributes; CSP |
| F11 | `trustServerCertificate=true` on the database connection | Medium | Validated TLS 1.2, forced encryption |

Root causes, reproduction steps and limits are in [docs/security/SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md). Release gates and open items: [docs/security/FINAL_ACCEPTANCE.md](docs/security/FINAL_ACCEPTANCE.md).

## Architecture

<picture>
  <source media="(max-width: 599px) and (prefers-color-scheme: dark)" srcset="docs/security/media/grade-path-narrow-dark.svg">
  <source media="(max-width: 599px)" srcset="docs/security/media/grade-path-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/security/media/grade-path-dark.svg">
  <img alt="Three lanes: browser, application and database. The browser encrypts a grade with the lecturer's public key. The application checks that the lecturer owns the student, raises the version and signs the record with Ed25519. Stored procedures, its only way into the database, check role and owner again and write ledger tables. When the grade is read back, the application verifies the signature and compares the version with a journal; the signing key and the journal are kept off the database. Only then does the browser decrypt the grade, with a private key that cannot be exported. An administrator who edits a row directly goes past the application, so the row fails that check." src="docs/security/media/grade-path.svg">
</picture>

| Property | Mechanism |
|---|---|
| Confidentiality of grades and salaries | RSA-OAEP-2048 in the employee's browser; private key never leaves the browser |
| Authenticity | Ed25519 signature by the application after authorization, with the key kept outside the database |
| Freshness | Monotonic versions checked against an external checkpoint journal |
| Accountability | Session actor and request id on every audit row; append-only ledger table; ledger digests verified from outside the database |

## Screenshots

Synthetic data, captured from the running application in a headless browser (1440 × 900 px viewport captures, not resized).

| | |
|---|---|
| ![Dashboard with a verified encryption key](docs/security/media/02-dashboard-key-verified.png) | ![Grades decrypted after signature verification](docs/security/media/03-grades-verified.png) |
| The employee's own key is registered and **VERIFIED**; the private key is non-extractable | Grades entered through the UI, signed by the application, decrypted in the browser |
| ![A DBA-modified grade is rejected](docs/security/media/04-grades-dba-tamper-detected.png) | ![Audit log](docs/security/media/06-audit-log-admin.png) |
| A DBA copied another row's ciphertext into HP002: **Integrity check failed** | Administrator's view of the append-only audit log, including the integrity failure |

`05-xss-payload-rendered-as-text.png` shows the F10 payload stored as a student name and rendered as text.

Details: [SECURITY_ARCHITECTURE.md](docs/security/SECURITY_ARCHITECTURE.md) · [THREAT_MODEL.md](docs/security/THREAT_MODEL.md) · [DATABASE_ACCESS_MODEL.md](docs/security/DATABASE_ACCESS_MODEL.md)

## Repository layout

| Path | Contents |
|---|---|
| `src/main/java/.../config`, `security`, `integrity`, `audit` | Security configuration, authentication, signing and checkpoints, audit |
| `database/hardened/` | Schema, procedures, grants, SQL Server Audit, `apply.sh` |
| `database/coursework-baseline/` | Original coursework scripts, unchanged |
| `security/repro/baseline/` | Scripts that reproduce F1–F7 and F10 against the original build |
| `security/demo/demo.sh` | Demonstration against the hardened deployment |
| `security/evidence/` | Captured output of both |
| `docs/security/` | Review, threat model, architecture, access model, test plan and results, deployment and CI guides |

## Run locally (Docker)

Requires Docker with Compose. SQL Server images are x86-64 only; on Apple Silicon they run under emulation, which Microsoft does not support.

```bash
scripts/dev-setup.sh            # random secrets, development CA, certificates, signing key (git-ignored)
docker compose up -d --build
open https://localhost:8443/    # user "admin"; password in deploy/secrets/bootstrap_admin_password
security/demo/demo.sh           # the ten demonstrations, with real output
scripts/ledger-digest.sh generate && scripts/ledger-digest.sh verify   # ledger digests outside the database
```

SQL Server is not published on any port. See [DEPLOYMENT_SECURITY.md](docs/security/DEPLOYMENT_SECURITY.md).

### Run in GitHub Codespaces

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/tranlynhathao/CSC15002-Database-Security-Stored-Procedure)

The same deployment runs in a codespace on x86-64 under the viewer's own GitHub account; nothing is hosted publicly. Steps and security notes: [CODESPACES.md](docs/security/CODESPACES.md).

## Tests

```bash
./mvnw test     # unit and web-security tests (no database)
./mvnw verify   # plus SQL Server 2022 integration tests via Testcontainers (Docker required)
./mvnw test -Dtest=RecordSignerTest                    # a single class
./mvnw verify -Dtest=NONE -Dsurefire.failIfNoSpecifiedTests=false -Dit.test=IntegrityIT
```

The integration tests start SQL Server with forced TLS. They apply the schema through `apply.sh` with three separate identities, and connect as the least-privilege runtime login with certificate validation. Requirement-to-test mapping: [SECURITY_TEST_PLAN.md](docs/security/SECURITY_TEST_PLAN.md). Recorded results and environment: [SECURITY_TEST_RESULTS.md](docs/security/SECURITY_TEST_RESULTS.md). On GitHub Actions (ubuntu-24.04, x64) 56 unit/web tests and 52 SQL Server integration tests pass (run [51117443616](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/actions/runs/51117443616)).

## CI

GitHub Actions jobs, each with a gate:
- build, unit tests and SQL Server integration tests;
- gitleaks on the full history, with a seeded self-test;
- CodeQL `security-extended`, with a severity gate and reviewed exceptions;
- OSV-Scanner on a CycloneDX SBOM;
- Trivy on the image and the Dockerfile.

Actions are pinned to commit SHAs and run with read-only permissions. See [CI_SECURITY.md](docs/security/CI_SECURITY.md).

## Limitations

- A compromised application host can forge records (it holds the signing key and the checkpoint journal). The database trusts the runtime login to state the acting user.
- A DBA deleting a student together with their grades is not detected. A whole-database restore is detected only by `scripts/ledger-digest.sh verify` against digests generated earlier and kept outside the database; generation is manual and the store is a host directory, not immutable storage.
- Throttling is in memory and per instance.
- Coursework accounts that have not signed in again keep crackable SHA-1 digests until they are reset.
- The coursework credential (F8) was public from March to December 2026 and counts as compromised. This project no longer uses that server; only the server's owner can disable the account.
- The runtime image has 8 HIGH/CRITICAL OS findings with no upstream fix at the time of the review.
- SQL Server ran under unsupported emulation on the development machine; the supported run is the x86-64 CI job.

## Original coursework

The Lab 4 design (browser-side SHA-1 and RSA, `SP_*` procedures) is documented by the scripts in `database/coursework-baseline/` and at tag `coursework-baseline`. Its known weaknesses are the findings above.

## License

[MIT](LICENSE). Security issues: see [SECURITY.md](SECURITY.md).
