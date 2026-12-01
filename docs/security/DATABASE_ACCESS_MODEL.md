# Database Access Model

## Identities

| Principal | Kind | Used by | Permissions | Created by |
|---|---|---|---|---|
| `sa` (or another sysadmin) | Server | `00_bootstrap_server.sql`, `40_sql_server_audit.sql` only | sysadmin | Container image |
| `dbsec_migrator` | Login + user | `10_schema.sql`, `20_procedures.sql`, `30_permissions.sql`, `90_seed_reference.sql` | `db_owner` of `QLSVNhom` only; not sysadmin | `00_bootstrap_server.sql` |
| `dbsec_app` | Login + user | The application at runtime | Member of `app_runtime` only | `00_bootstrap_server.sql` |
| `app_runtime` | Database role | — | See below | `30_permissions.sql` |

Passwords for all three logins are random, are created by `scripts/dev-setup.sh` (or the test harness), and are passed to `sqlcmd` through the environment from secret files. Logins use `CHECK_POLICY = ON`. `dbsec_app` also has `DENY VIEW ANY DATABASE` at server level.

## Runtime role `app_runtime`

**Granted:** `EXECUTE` on exactly these 25 procedures. The grants are per object, never `ON SCHEMA`, so new procedures are not reachable until they are granted.

| Area | Procedures |
|---|---|
| Health | `USP_HEALTH_PING` |
| Authentication | `USP_AUTH_GET_CREDENTIAL`, `USP_AUTH_UPGRADE_LEGACY_PASSWORD`, `USP_AUTH_CHANGE_PASSWORD` |
| Employees | `USP_EMP_BOOTSTRAP_ADMIN`, `USP_EMP_CREATE`, `USP_EMP_GET_SELF`, `USP_EMP_GET_FOR_ADMIN`, `USP_EMP_LIST`, `USP_EMP_SET_PUBKEY`, `USP_EMP_SET_SALARY` |
| Classes | `USP_CLASS_LIST`, `USP_CLASS_CREATE`, `USP_CLASS_UPDATE`, `USP_CLASS_DELETE` |
| Students | `USP_STUDENT_LIST`, `USP_STUDENT_CREATE`, `USP_STUDENT_UPDATE`, `USP_STUDENT_DELETE` |
| Courses | `USP_COURSE_LIST` |
| Grades | `USP_GRADE_LIST`, `USP_GRADE_GET_VERSION`, `USP_GRADE_UPSERT` |
| Audit | `USP_AUDIT_WRITE` (only `AUTH.*` and `INTEGRITY.*` events), `USP_AUDIT_LIST` |

**Denied on `SCHEMA::dbo`:** SELECT, INSERT, UPDATE, DELETE, REFERENCES, ALTER, VIEW DEFINITION. Also denied: CREATE TABLE, PROCEDURE, VIEW, FUNCTION and SCHEMA.

**Not granted (and not denied):** CONTROL and TAKE OWNERSHIP. `DENY CONTROL` on the schema implies `DENY EXECUTE` and overrode every procedure grant during development. `DatabasePermissionsIT` would catch it if it came back.

**Not a member of:** sysadmin, db_owner, db_datareader, db_datawriter, db_ddladmin. `runtimePrincipalHasNoBroadRolesAndLimitedServerVisibility` checks this.

## Why the procedures work without table permissions

Every procedure and table is owned by `dbo`. When a `dbo` procedure references a `dbo` table, SQL Server does not check the caller's permissions on the table (ownership chaining). As a result:
- the DENYs on the schema do not affect the procedures;
- a later mistake, such as adding `dbsec_app` to `db_datareader`, would still be overridden by the DENY;
- procedures use no dynamic SQL, which would break the chain and require direct permissions. `StaticSourcePolicyTest` checks for `sp_executesql` and `EXEC(`.

Module signing with certificates is not used. No procedure needs a permission that ownership chaining does not already cover, so a signed module would only add privilege.

## Checks inside procedures

| Check | How |
|---|---|
| Actor | `@ACTOR` comes from the application's server-side session, never from the request body |
| Role | Administrative procedures require `VAITRO = 'ADMIN' AND IS_ACTIVE = 1` for `@ACTOR`; otherwise a `DENIED` audit row and `THROW 50403` |
| Ownership | Class, student and grade procedures require `LOP.MANV = @ACTOR` |
| Same response | A class that does not exist and a class owned by someone else give the same 403 |
| Concurrency | Versioned writes use compare-and-swap on `EXPECTED_VERSION` and require `NEW_VERSION > EXPECTED_VERSION` |
| Password values | Only `$argon2id$...` strings are accepted as password hashes |

## Error contract

| Number | Meaning | HTTP |
|---|---|---|
| 50400 | Invalid input | 400 |
| 50403 | Forbidden, including "not yours" and "does not exist" for owned objects | 403 |
| 50404 | Not found where existence is not sensitive | 404 |
| 50409 | Conflict: duplicate identifier or concurrent change | 409 |
| Any other number | Internal | 500, generic message with request id |

## Auditing

| Layer | What | Tamper resistance |
|---|---|---|
| `AUDIT_LOG` | Actor, action, target, outcome, request id, detail (version, ciphertext digest; never a value) for every change and every denied attempt in the procedures, plus sign-in and integrity events from the application | Append-only ledger table: UPDATE/DELETE refused even for `db_owner` and `sa` (Msg 37359). Page-level tampering and whole-database restores are detectable with `sys.sp_verify_database_ledger` against digests stored elsewhere: `scripts/ledger-digest.sh generate|verify` (run as `dbsec_migrator`; the database has `ALLOW_SNAPSHOT_ISOLATION ON`, which verification requires). The runtime login can generate a digest but cannot read ledger views (229) or verify (262) |
| `BANGDIEM` ledger history | Every version of every grade row, with the transaction | Updatable ledger table (`BANGDIEM_Ledger` view) |
| SQL Server Audit `DBSEC_AUDIT` | Failed logins; principal, role, permission and audit changes; DDL; INSERT/UPDATE/DELETE on `BANGDIEM` and `NHANVIEN` by any principal | Files outside the database (`/var/opt/mssql/audit`). A sysadmin can stop the audit (recorded while running) or delete files with OS access. Shipping to a separate store is not implemented |

## Applying the scripts

`database/hardened/apply.sh` runs the scripts in order with the identity each one needs. It reads passwords from files and uses `sqlcmd -N` (encrypt, validate) by default.

| Order | Script | Identity |
|---|---|---|
| 1 | `00_bootstrap_server.sql` | sysadmin |
| 2 | `10_schema.sql` | migrator |
| 3 | `20_procedures.sql` | migrator |
| 4 | `30_permissions.sql` | migrator |
| 5 | `90_seed_reference.sql` | migrator |
| 6 | `40_sql_server_audit.sql` | sysadmin |

The coursework scripts are kept, unchanged, in `database/coursework-baseline/` for reference and reproduction only.
