# Deployment Security

This describes the local, reproducible Compose deployment. It shows the controls; it is **not** a production deployment and does not claim enterprise network segmentation. A single Compose network boundary on one Docker host is not equivalent to separate hosts or VPCs.

## Run it

```bash
scripts/dev-setup.sh                 # random secrets, dev CA, TLS certificates, Ed25519 signing key (git-ignored)
docker compose up -d --build         # db-tls-init → db (healthy) → db-migrate → app
curl --cacert deploy/certs/ca.crt https://localhost:8443/api/health
security/demo/demo.sh                # optional: the ten demonstrations with real output
scripts/ledger-digest.sh generate    # store a ledger digest outside the database (deploy/ledger-digests/)
scripts/ledger-digest.sh verify      # verify the database against every stored digest
```

Sign in at `https://localhost:8443/` as `admin`; the password is in `deploy/secrets/bootstrap_admin_password`. Trust `deploy/certs/ca.crt` in the browser, or accept the warning for local use only. On Apple Silicon, SQL Server runs under amd64 emulation, which Microsoft does not support; expect slow start-up.

## Services

| Service | Image | Runs as | Network | Purpose |
|---|---|---|---|---|
| `db-tls-init` | SQL Server 2022 CU20 (digest-pinned) | root, `network_mode: none` | none | Copies the TLS certificate and key with the owner and mode SQL Server needs; writes `mssql.conf` (`tlsprotocols = 1.2`, `forceencryption = 1`) |
| `db` | same | `mssql` (10001) | `backend` only | SQL Server. **No published port.** `sa` password read from a secret file into the server process only, never into the container configuration |
| `db-migrate` | same | root, short-lived | `backend` | Trusts the development CA, then runs `apply.sh` with three identities over validated TLS (`sqlcmd -N`, no `-C`) |
| `app` | `Dockerfile` (distroless Java 21, Debian 13, digest-pinned) | 65532 (non-root) | `backend` + `frontend` | HTTPS on `127.0.0.1:8443` only; `read_only: true`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges` |

`backend` is an `internal: true` network: containers on it have no route out of the Docker host, and nothing on it is published. The application is the only service that joins `frontend`.

## Secrets

| Secret | File (git-ignored) | Consumer |
|---|---|---|
| SQL Server `sa` | `deploy/secrets/db_sa_password` | `db`, `db-migrate` |
| `dbsec_migrator` | `deploy/secrets/db_migrator_password` | `db-migrate` |
| `dbsec_app` | `deploy/secrets/db_app_password` | `db-migrate` (creates the login), `app` (via configtree as `db_app_password`) |
| DB truststore and its password | `deploy/certs/db-truststore.p12`, `deploy/secrets/db_truststore_password` | `app` (driver property, not in the URL) |
| HTTPS keystore and its password | `deploy/certs/app.p12`, `deploy/secrets/app_tls_keystore_password` | `app` |
| First administrator | `deploy/secrets/bootstrap_admin_password` | `app` (used only if no administrator exists) |
| Record-signing key | `deploy/secrets/integrity/dev-k1.{key,pub}.pem` | `app` (read-only bind mount; never in the database) |

- Compose file secrets are bind mounts. Outside Swarm, their owner and mode cannot be set per container, so files are mode 0644 inside 0700 directories on the host. Keep `deploy/` on a private volume of a single-user machine.
- In a real deployment, use the platform's secret store (Kubernetes secrets with a CSI driver, Vault, a cloud secret manager), and a KMS or HSM for the signing key.
- `.gitignore` excludes `deploy/`, `.env*`, `*.pem`, `*.key`, `*.p12`, `*.jks` and `var/`, and gitleaks runs in CI.

## TLS

| Link | Configuration |
|---|---|
| Browser → app | PKCS#12 keystore for `localhost`/`127.0.0.1`, TLS 1.3 and 1.2, HSTS on HTTPS responses, `Secure` cookies |
| App → SQL Server | `encrypt=true;trustServerCertificate=false;hostNameInCertificate=db;trustStore=/run/secrets/db_truststore` |
| Migrations → SQL Server | `sqlcmd -N` with the development CA installed in the container trust store |
| Server side | Certificate for `db` issued by the development CA, `tlsprotocols = 1.2`, `forceencryption = 1` |

`encrypt=strict` (TDS 8) was tried first against this SQL Server image, and the handshake was closed by the server. Validated `encrypt=true` was used instead, and its negative cases (unrelated CA, wrong host name) are covered by `AuditAndTransportIT`.

For local development **without** Docker, use a truststore exactly as in `env.example`. Do not use `trustServerCertificate=true`; the build test `StaticSourcePolicyTest` rejects it in committed configuration.

## Persistent data

| Volume | Contents | Note |
|---|---|---|
| `mssql-data` | Database files, certificates, `mssql.conf`, SQL Server Audit files | The audit files live with the database; ship them off-host for stronger tamper evidence |
| `integrity-checkpoints` | Rollback checkpoint journal | Mounted **only** into `app`. Must not be writable by whoever administers the database |

## Image

- **Build stage:** `eclipse-temurin:21-jdk-jammy` (digest-pinned) with the Maven wrapper.
- **Runtime:** `gcr.io/distroless/java21-debian13:nonroot`: no shell, no package manager, UID 65532.
- The Trivy gate fails on fixable HIGH/CRITICAL findings. At the time of the review the image had 8 HIGH/CRITICAL findings with no fix available (`libexpat1`, `libuuid1`). Switching from Debian 12 removed 11 fixable ones.
- Dependabot proposes digest and base-image updates weekly.

## Exposed coursework credential (F8)

The coursework used a shared SQL Server that does not belong to this project, and its login was public in this repository from 2026-03-27 to 2026-12-22. The present application does not use that server: it runs its own SQL Server with secrets generated on the machine. Removing the login from the files and the history does **not** make the old account safe. Its owner should:

1. **Revoke or rotate now.**
   - If you administer the server: `ALTER LOGIN [<login>] WITH PASSWORD = N'<new strong password>';`, or `ALTER LOGIN [<login>] DISABLE;` if the account is no longer needed.
   - Otherwise, ask the server administrator to reset or disable it, and say that it was exposed publicly from 2026-03-27.
2. **Check for misuse.** Review the SQL Server error log or an audit for successful logins by that login from unexpected addresses since 2026-03-27, and review changes to the coursework database.
3. **Remove reuse.** If the same password is used anywhere else, change it there too.
4. **Repository history (done 2026-12-22).** The repository was published again with a history that never contains the value. Earlier clones and caches may still keep it, which is why the old account has to be disabled as well.
5. **Enable GitHub protections** under Settings → Code security: secret scanning, push protection, Dependabot alerts and security updates. They were all disabled when first checked on 2026-12-01 and have been enabled since.

Whether the old account has been disabled is not confirmed; see [SECURITY_REVIEW.md](SECURITY_REVIEW.md#f8--database-credential-in-a-public-repository).
