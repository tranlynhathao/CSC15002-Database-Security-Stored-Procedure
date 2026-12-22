# Threat Model

Method: assets, trust boundaries and attackers first, then STRIDE per boundary. Requirement references point to OWASP ASVS 5.0.0 chapters and are used as a checklist. They do not claim compliance.

## System

```
 Browser (staff, admin)                     Application host                         Database host
 ┌───────────────────────┐  HTTPS   ┌───────────────────────────────┐  TLS 1.2   ┌───────────────────────┐
 │ pages + Web Crypto     │────────▶│ Spring Boot (Spring Security)  │──────────▶│ SQL Server 2022        │
 │ RSA-OAEP private key   │         │ Ed25519 record-signing key     │ dbsec_app │ procedures (USP_*)     │
 │ (non-extractable)      │         │ version checkpoint journal     │ EXECUTE   │ tables, ledger tables  │
 └───────────────────────┘         └───────────────────────────────┘   only    │ SQL Server Audit files  │
                                                                                └───────────────────────┘
                                      dbsec_migrator (schema), sysadmin (bootstrap/audit) — not used at runtime
```

## Assets

| Asset | Where | Protection goal |
|---|---|---|
| Exam grades | `BANGDIEM` (ciphertext and signature) | Only the lecturer can read them; nobody can change them undetected |
| Salaries | `NHANVIEN.LUONG` (ciphertext and signature) | Only the employee can read theirs; changes are attributable |
| Credentials | `NHANVIEN.PASSWORD_HASH` (Argon2id), `SINHVIEN.PASSWORD_HASH` | Not reusable as credentials; costly to crack |
| Employees' RSA private keys | Browser IndexedDB (non-extractable), PEM backup held by the employee | Never leave the employee's control |
| Employees' RSA public keys | `NHANVIEN.PUBKEY` (signed) | Not substitutable |
| Record-signing key | Application host (`INTEGRITY_KEYS_DIR`) | Never in the database |
| Version checkpoints | Application host volume | Not writable from the database host |
| Audit trail | `AUDIT_LOG` (append-only ledger), SQL Server Audit files | Tamper-evident and attributable |
| Sessions | Server-side session plus `DBSEC_SESSION` cookie | Not fixable, forgeable or stealable by script |
| Database principals and grants | SQL Server | Least privilege at runtime |
| Configuration secrets | Docker secrets / files | Never committed or logged |

## Trust boundaries

1. **Browser → application.** Everything from the browser is untrusted: bodies, identifiers, roles, ciphertext.
2. **Application → SQL Server.** The application is trusted to state the actor (`@ACTOR`). SQL Server enforces object ownership and roles for that actor, and limits what the runtime login can do at all.
3. **Runtime principal → data.** `dbsec_app` reaches data only through approved procedures.
4. **Database administrator → stored data.** The DBA can read and write all tables, and the design assumes they may be curious or malicious. This is the boundary the coursework was meant to address.
5. **Signer → database.** The signing key and checkpoints are on the application host, so the DBA cannot reach them.
6. **CI/CD → deployment configuration.** The workflow has read-only repository access, third-party actions are pinned to commit SHAs, and secrets are not used in CI.

## Attackers

| Attacker | Capability assumed |
|---|---|
| A1 Unauthenticated network user | Can reach HTTPS 8443 only |
| A2 Authenticated staff member | Valid STAFF session; may craft any request |
| A3 Malicious or compromised user session | Script running in the page (for example XSS) |
| A4 Holder of a leaked database credential | Can log in to SQL Server with that credential |
| A5 Database administrator | Full control of SQL Server data, ledger tables and Audit configuration; **no** access to the application host |
| A6 Compromised application process or host | Signing key, checkpoint journal, runtime database login |

## STRIDE

| Boundary | Threat | Attacker | Control | Test / evidence |
|---|---|---|---|---|
| 1 | **S**poofing: password guessing, credential stuffing | A1 | Argon2id, generic failures with equal cost, per-account and per-address throttling | `AuthenticationIT`, `LoginThrottleTest` |
| 1 | **S**poofing: pass-the-hash with a stolen digest | A1+A4 | Server verifies the plaintext; legacy digests are only compared, never accepted as credentials | `legacySha1AccountMigratesOnlyWithThePlaintextPassword` |
| 1 | **S**poofing: session fixation, cross-site requests | A1 | New session at login; CSRF token rotated; `SameSite=Strict`; no CORS | `validLoginSucceedsAndRotatesTheSession`, `stateChangesWithoutTheCsrfTokenAreRejectedOnARealSession` |
| 1 | **E**levation: staff using admin functions | A2 | URL rules, `@PreAuthorize`, role check inside the procedure | `AuthorizationIT`, `WebSecurityTest`, `procedureLevelRoleCheckHoldsEvenIfTheApplicationLayerIsBypassed` |
| 1 | **E**levation: access to another lecturer's data (IDOR) | A2 | Ownership checks in every procedure using `@ACTOR` from the session | `staffCannotReadOrModifyAnotherLecturersClassStudentsOrGrades`, `requestBodiesCannotChooseTheActor` |
| 1 | **I**nformation disclosure: diagnostics, SQL errors, enumeration | A1 | Endpoint removed, errors mapped by number, generic login response | `WebSecurityTest`, `AuthorizationIT` |
| 1 | **T**ampering via script injection | A3 | Strict CSP, no inline code, output encoding, non-extractable keys | `StaticSourcePolicyTest`, browser test in `hardened-demo.txt` |
| 2 | **S**poofing SQL Server (man in the middle) | network | TLS 1.2, certificate and host-name validation | `certificateFromAnUntrustedCaOrForTheWrongHostIsRejected` |
| 3 | **E**levation by the runtime login | A4 (holding `dbsec_app`) | EXECUTE on 25 procedures only; DENY on tables and DDL | `DatabasePermissionsIT` |
| 4 | **T**ampering: forge, copy or alter grades and salaries | A5 | Ed25519 signature over identity, version, signer and ciphertext digest | `IntegrityIT` |
| 4 | **T**ampering: restore an older signed row | A5 | Version compared with the external checkpoint | `restoringAnOlderCorrectlySignedVersionIsDetectedAsRollback` |
| 4 | **T**ampering: substitute a public key | A5 | Signed key registration; the browser encrypts only to `VERIFIED` keys | `substitutedPublicKeyIsDetectedAndNothingIsEncryptedToIt` |
| 4 | **I**nformation disclosure: read grades or salaries | A5 | Encrypted in the browser to the employee's key; no private key in the database or application | design; `encryptFor` refuses unverified keys |
| 4 | **R**epudiation: deny or hide changes | A5, A2 | Append-only ledger `AUDIT_LOG`, `BANGDIEM` ledger history, SQL Server Audit to files | `auditLogIsAppendOnlyEvenForTheDatabaseOwner`, `ledgerHistoryRecordsDirectChangesToGrades`, `sqlServerAuditRecordsDirectDbaChangesOutsideTheApplication` |
| 6 | **T**ampering / forging records | A6 | Not prevented. See residual risks | — |

## What is and is not protected against a privileged DBA (A5)

| The DBA can | Result |
|---|---|
| Read `BANGDIEM` / `LUONG` | Ciphertext only |
| Write a new ciphertext, signer, version or signature | Shown as `INVALID_SIGNATURE`; ciphertext withheld; audit event |
| Copy a valid signed row to another student or course | `INVALID_SIGNATURE` (identity is signed) |
| Restore an older, valid signed version | `ROLLBACK_DETECTED` |
| Delete a single grade row | `MISSING` while the student still exists |
| Replace an employee's public key | Key shows `INVALID_SIGNATURE`; no new data is encrypted to it; grade writes refused |
| Update or delete `AUDIT_LOG` rows | Refused (append-only ledger, Msg 37359) |
| **Delete a student together with all their grades** | **Not detected in the application** (no reconciliation report) |
| **Restore the whole database from an old backup** | Grade rows show `ROLLBACK_DETECTED` through the external checkpoint, and `scripts/ledger-digest.sh verify` fails against any digest stored after the backup (`LedgerDigestIT`: Msg 37368). Detection depends on digests having been generated and kept outside the DBA's reach; generation is **manual** and the store is a host directory |
| **Disable or drop SQL Server Audit, delete audit files** | Recorded by `AUDIT_CHANGE_GROUP` while the audit is running; the files are on the database host, so a DBA with OS access can remove them. Shipping files off-host is **not implemented** |
| **Drop the ledger table** | Ledger keeps dropped tables visible in `sys.dropped_ledger_tables`; detection is manual |
| Deny service (drop tables, lock rows) | Not addressed |

## Residual risks

1. **Compromised application host (A6).** The holder of the signing key and the journal can forge valid records and move checkpoints. Mitigations outside this project: a KMS or HSM for signing, and checkpoints in an append-only store under a different administrator.
2. **The database trusts `@ACTOR` from the runtime login.** Anyone holding `dbsec_app` and its password can act as any employee within the approved procedures, though not beyond them. Using SQL Server `SESSION_CONTEXT` set by a separate trusted component would not remove this while the application holds the login.
3. **Script running in the page (A3)** can use the non-extractable key while the page is open (decrypt, then read the result). CSP and the removal of inline code reduce the chance of such script; key non-extractability limits the damage to the session.
4. **The browser trusts the server's integrity result.** Verification happens on the server. A browser-side check against a pinned signing public key would also cover a compromised server, but was not implemented.
5. **Legacy SHA-1 digests** of coursework accounts that have not signed in again remain crackable offline.
6. **Throttling** is per instance and in memory, and keyed by TCP peer address. Account lockout can be abused to deny service to a known account for 15 minutes at a time.
7. **Audit volume.** Failed sign-ins write audit rows to an append-only table that cannot be pruned. Throttling bounds the rate per account and per address, not globally.
8. **Exposed coursework credential (F8)** concerns the old coursework server only, until its owner disables the account. This application does not use it.
9. **Base image** has 8 HIGH/CRITICAL OS findings with no upstream fix (`libexpat1`, `libuuid1`, Debian 13) at the time of the scan.
10. **SQL Server on arm64 development machines** runs under emulation, which Microsoft does not support. Supported test runs are on x86-64 CI.
