# Security Architecture

## Request path

```
Browser ──HTTPS──▶ RequestIdFilter ─▶ Spring Security filter chain ─▶ Controller ─▶ Service ─▶ Repository ─▶ USP_* ─▶ tables
                   (X-Request-ID)     CSRF · session · headers ·       no actor in   @PreAuthorize   Procedures   role/ownership
                                       URL rules (deny by default)     body          + integrity     (typed call) + audit row
```

- **RequestIdFilter** assigns a correlation id. It goes into the logs, the `X-Request-ID` response header and the `REQUEST_ID` column of every audit row the request produces.
- **Spring Security** (`config/SecurityConfig.java`):
  - URL rules deny by default: static pages, `/api/health` and the login/logout endpoints are public; `/api/employees/**` and `/api/audit/**` require ADMIN; everything else under `/api/**` requires a session; any other path is denied.
  - Double-submit CSRF token and session-based security context.
  - JSON 401/403 responses, CSP, HSTS (HTTPS only), frame, referrer, MIME-sniffing, COOP and permissions headers.
- **Controllers** take the actor from `CurrentUser.require()`. Request bodies carry no actor id or role (`dto/Requests.java`).
- **Services** add method security on administrative operations and perform the integrity steps.
- **Repositories** call stored procedures through `db/Procedures.java` with explicitly typed parameters. There is no SQL text in Java.
- **Procedures** re-check role and ownership for `@ACTOR`, raise numbered errors and write the audit row.
- **GlobalExceptionHandler** maps errors 50400/50403/50404/50409 to HTTP status codes. Any other database error becomes a generic 500 with the request id.

## Authentication

| Aspect | Implementation |
|---|---|
| Credential | Plaintext over TLS, verified on the server |
| Storage | Argon2id (m = 19 MiB, t = 2, p = 1), encoded with parameters and salt |
| Unknown user, bad password, disabled, legacy | All return the same 401 body and cost one Argon2id verification |
| Throttling | 5 failures per name, 20 per address, 15-minute window and block, 429 + `Retry-After` |
| Session | New session id at login, `DBSEC_SESSION` cookie `Secure; HttpOnly; SameSite=Strict`, 30-minute timeout |
| CSRF | `XSRF-TOKEN` cookie (readable by page scripts) echoed in `X-XSRF-TOKEN`; rotated at login and logout |
| First administrator | Created at start-up from a password file only when no administrator exists; no default credentials |
| Migration | `LEGACY_SHA1` accounts move to Argon2id at their next successful sign-in |

## Confidentiality and integrity of grades and salaries

The three security properties use different mechanisms on purpose.

| Property | Mechanism | Key holder |
|---|---|---|
| Confidentiality | RSA-OAEP-2048/SHA-256 in the browser to the employee's public key | Employee: private key in the browser (non-extractable), PEM backup offered once |
| Authenticity (who wrote it, after authorization) | Ed25519 signature by the application after the procedure's ownership check | Application host, outside the database |
| Freshness (not rolled back) | Monotonic record version plus external checkpoint journal | Application host |

**Signed fields** (`integrity/RecordType.java`):

| Type | Fields |
|---|---|
| `GRADE` | `masv, mahp, version, signer, ciphertext_sha256` |
| `SALARY` | `manv, version, signer, ciphertext_sha256` |
| `PUBKEY` | `manv, version, signer, pubkey_sha256` |

**Canonical form.** `"dbsec-record-signature/v1"`, the type, the key id, then each name and value in a fixed order. Every element has a 4-byte length prefix. The key id is signed, so a signature cannot be re-labelled with another key id.

**Write path for a grade** (`service/GradeService.save`):
1. Load the lecturer's registered key and require `VERIFIED`.
2. Require the ciphertext length to equal the key's modulus length.
3. `USP_GRADE_GET_VERSION` checks ownership and returns the current version.
4. `next = max(dbVersion, checkpoint) + 1`. If the checkpoint is ahead of the database, the `INTEGRITY.CHECKPOINT_AHEAD` audit event is recorded.
5. Sign the fields and call `USP_GRADE_UPSERT`, which uses compare-and-swap on the expected version and writes its audit row in the same transaction.
6. Advance the checkpoint.

**Read path** (`GradeService.list`). Each row is verified and classified as `VERIFIED`, `INVALID_SIGNATURE`, `UNKNOWN_KEY`, `UNSIGNED`, `NOT_CHECKPOINTED` or `ROLLBACK_DETECTED`. Checkpointed records missing from the result are reported as `MISSING`. Ciphertext is returned only for `VERIFIED` rows, and every other status writes an `INTEGRITY.GRADE_VERIFY` audit event. Inside the decrypted payload, the browser additionally checks that the identifiers match the row.

**Keys.**
- `INTEGRITY_KEYS_DIR` holds `<kid>.pub.pem` for every trusted key and `<kid>.key.pem` for the active key only.
- Rotation: add a new key pair, set `INTEGRITY_ACTIVE_KID`, and keep the old public key so that historical records still verify. Deleting an old public key revokes it; its records then report `UNKNOWN_KEY`.
- The application refuses to start without a valid active private key.

**Employee key registration.** The employee's browser generates the key pair. The server validates RSA 2048–4096 with exponent 65537, converts the key to canonical SPKI PEM, signs a `PUBKEY` record, and stores it with compare-and-swap.

## Database layer

See [DATABASE_ACCESS_MODEL.md](DATABASE_ACCESS_MODEL.md).

- Three identities: sysadmin for bootstrap and SQL Server Audit, `dbsec_migrator` for schema, `dbsec_app` for runtime.
- Ownership chaining from `dbo` procedures to `dbo` tables; no dynamic SQL; no cross-database access.
- `AUDIT_LOG` is an append-only ledger table; `BANGDIEM` is an updatable ledger table with history.
- SQL Server Audit writes server- and database-level security events, plus direct DML on `BANGDIEM`/`NHANVIEN`, to files.

## Browser

- CSP without `unsafe-inline`/`unsafe-eval`; all scripts and styles come from `'self'`.
- Event handling uses delegated `data-action`, `data-href` and `data-close-modal` attributes (`assets/js/api.js`).
- Server messages and data are rendered as text, or HTML-escaped in templates.
- Private keys are non-extractable `CryptoKey` objects in IndexedDB, keyed by employee id and the fingerprint of the registered public key, and are cleared at logout.

## Transport

- **Browser to app.** HTTPS (TLS 1.3/1.2) from a PKCS#12 keystore; HSTS on HTTPS responses.
- **App to SQL Server.** `encrypt=true;trustServerCertificate=false;hostNameInCertificate=db` with a truststore. The truststore password is a driver property read from a secret file. The server sets `forceencryption = 1` and `tlsprotocols = 1.2`.

## Logging

- Every log line carries `req=<request id>`.
- Security events go to the `security.audit` logger (`event=AUTH.LOGIN outcome=FAILURE actor=... target=...`), with values stripped of CR/LF and length-limited.
- Passwords, hashes, private keys, session ids and ciphertext are never logged. `logsAndAuditRowsDoNotContainPasswords` checks this.
