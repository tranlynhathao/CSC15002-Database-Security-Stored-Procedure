# Security Test Plan

Each security requirement maps to an executable test. ASVS 5.0.0 chapter numbers are given for orientation only.

| Suite | Kind | Needs | Run with |
|---|---|---|---|
| `*Test` | Unit and Spring MVC web-layer tests (`@WebMvcTest`, real `SecurityConfig`) | JDK only | `./mvnw test` |
| `*IT` | Spring Boot + **SQL Server 2022** via Testcontainers, TLS forced, schema applied by the real `apply.sh` with three identities | Docker; x86-64 for a supported run | `./mvnw verify` |
| `security/demo/demo.sh` | End-to-end against the Compose deployment | Docker Compose | see [README](../../README.md) |
| `security/repro/baseline/*` | Attacks against the **original** build | Baseline jar and SQL Server | see [SECURITY_REVIEW.md](SECURITY_REVIEW.md) |

## Requirement → test

### Authentication (F2, F4, F5) — ASVS V6, V2

| Requirement | Test |
|---|---|
| Valid login works; session id changes at login | `AuthenticationIT.validLoginSucceedsAndRotatesTheSession` |
| Unknown user and wrong password: identical response | `AuthenticationIT.unknownUserAndWrongPasswordAreIndistinguishable`, `WebSecurityTest.failedLoginResponseIsGeneric` |
| No timing oracle for account existence | `AuthenticationIT.unknownUserAndWrongPasswordTakeComparableTime` (ratio < 3; measured values recorded) |
| Throttling after repeated failures; correct password refused while blocked; no existence leak; other accounts unaffected | `AuthenticationIT.repeatedFailuresAreThrottledWithoutRevealingAccountExistence`, `LoginThrottleTest` (7) |
| Argon2id with OWASP parameters, unique salts, never returned by the API | `PasswordServiceTest.hashesWithArgon2idOwaspBaselineParametersAndUniqueSalt`, `AuthenticationIT.storedPasswordsAreArgon2idAndNeverReturned` |
| Legacy SHA-1 digest is not a credential; migration only with the plaintext | `PasswordServiceTest.legacyDigestMatchesTheCourseworkFormatAndIsNotABearerCredential`, `AuthenticationIT.legacySha1AccountMigratesOnlyWithThePlaintextPassword` |
| Password policy; change requires the current password | `PasswordServiceTest.newPasswordPolicy`, `AuthenticationIT.passwordChangeRequiresTheCurrentPasswordAndThePolicy` |
| Logout invalidates the session | `AuthenticationIT.logoutInvalidatesTheSession` |

### Authorization (F3, F6) — ASVS V8

| Requirement | Test |
|---|---|
| Deny by default; anonymous callers reach only login and health | `AuthorizationIT.anonymousCallersReachOnlyLoginAndHealth`, `WebSecurityTest.anonymousRequestsToApiAreRejected` |
| Database diagnostics endpoint is gone | `WebSecurityTest.removedDatabaseDiagnosticsEndpointIsNotReachable`, `AuthorizationIT.databaseDiagnosticsAreNotExposedEvenToAdministrators` |
| Staff cannot create employees, read the directory or the audit log, or set salaries | `WebSecurityTest.staffCannotUseEmployeeManagementOrAudit`, `AuthorizationIT.staffCannotCreateEmployeesOrReadTheDirectory` |
| Administrators retain their functions | `WebSecurityTest.staffCanRegisterOwnKeyAndAdminCanManageEmployees`, `AuthorizationIT.administratorCanCreateEmployeesWithServerSideRoleChecks` |
| No cross-owner reads or writes of classes, students or grades | `AuthorizationIT.staffCannotReadOrModifyAnotherLecturersClassStudentsOrGrades` |
| The actor comes from the session, not the body | `AuthorizationIT.requestBodiesCannotChooseTheActor` |
| Role check holds in the database when the application is bypassed | `DatabasePermissionsIT.procedureLevelRoleCheckHoldsEvenIfTheApplicationLayerIsBypassed` |
| CSRF required on a real session | `AuthorizationIT.stateChangesWithoutTheCsrfTokenAreRejectedOnARealSession`, `WebSecurityTest.stateChangingRequestsRequireCsrfToken` |

### Database least privilege (F6) — ASVS V13

| Requirement | Test |
|---|---|
| Runtime principal cannot read any table (229) | `DatabasePermissionsIT.runtimePrincipalCannotReadTablesDirectly` (7 tables) |
| Cannot write tables | `DatabasePermissionsIT.runtimePrincipalCannotWriteTablesDirectly` |
| Cannot change schema, roles or procedures | `DatabasePermissionsIT.runtimePrincipalCannotChangeSchemaOrPermissions` |
| Cannot grant itself access | `DatabasePermissionsIT.runtimePrincipalCannotGrantItselfTableAccess` |
| Cannot call internal helpers or read procedure source | `DatabasePermissionsIT.runtimePrincipalCannotCallInternalHelpersOrReadDefinitions` |
| Cannot forge data-change audit events | `DatabasePermissionsIT.applicationAssertedAuditEventsCannotImitateDataChanges` |
| Approved procedures work | `DatabasePermissionsIT.approvedProcedureExecutionSucceeds` |
| Exactly 25 procedures granted, no broad roles, limited server visibility | `DatabasePermissionsIT.onlyTheExpectedProceduresAreGranted`, `...HasNoBroadRolesAndLimitedServerVisibility`, `StaticSourcePolicyTest.runtimeRoleIsGrantedProceduresIndividuallyAndNoBroadRoles` |
| Migrations use a separate principal | `DatabasePermissionsIT.migrationPrincipalIsSeparateFromTheRuntimePrincipal` (and every IT run applies the schema as `dbsec_migrator`) |
| No dynamic SQL; no `SP_` prefix | `StaticSourcePolicyTest.hardenedProceduresAvoidDynamicSqlAndTheSpPrefix` |

### Cryptographic integrity (F1) — ASVS V11

| Requirement | Test |
|---|---|
| An authorized write verifies | `RecordSignerTest.validSignatureVerifies`, `IntegrityServiceTest.authorizedWriteVerifies`, `IntegrityIT.legitimateGradeIsSignedAndVerified` |
| Unauthorized creation fails (forged ciphertext from the public key) | `IntegrityIT.dbaForgedCiphertextUsingThePublicKeyIsRejected`, `AuthorizationIT.staffCannotRead...` (ownership blocks writes) |
| Modified grade fails | `IntegrityServiceTest.modifiedCiphertextContextOrSignerFailsVerification`, `IntegrityIT.dbaForgedCiphertext...` |
| Changed student, course or employee context fails | `RecordSignerTest.anyChangedFieldInvalidatesTheSignature`, `IntegrityIT.copyingAValidSignedRowToAnotherStudentOrCourseFails` |
| Replaced or malformed signature fails | `RecordSignerTest.unknownKeyIdAndForgedOrMalformedSignaturesAreRejected`, `IntegrityIT.dbaChangingSignerVersionOrSignatureIsDetected` |
| Replaced public key is detected | `IntegrityIT.substitutedPublicKeyIsDetectedAndNothingIsEncryptedToIt` |
| Replay of an older version is detected | `IntegrityServiceTest.replayingAnOlderSignedVersionIsDetectedAsRollback`, `IntegrityIT.restoringAnOlderCorrectlySignedVersionIsDetectedAsRollback` |
| Key rotation keeps historical records valid; revocation makes them untrusted | `RecordSignerTest.rotationKeepsHistoricalSignaturesVerifiable`, `IntegrityServiceTest.checkpointSurvivesRestartAndKeyRotation` |
| Key id and record type are bound; encoding is injective | `RecordSignerTest.signatureIsBoundToRecordTypeAndKeyId`, `...canonicalEncodingIsInjective`, `...missingOrExtraFieldsAreRejected` |
| Deleted rows reported; legitimate deletes are not | `IntegrityIT.deletingAGradeDirectlyIsReportedAsMissing`, `IntegrityServiceTest.legitimateDeletionForgetsCheckpoints` |
| Salary encrypted to a verified key, signed, ciphertext length enforced | `IntegrityIT.salaryIsEncryptedToTheOwnersVerifiedKeyAndSigned` |
| Weak or foreign public keys rejected | `RsaPublicKeysTest` (2) |

### Browser security (F7, F10) — ASVS V3

| Requirement | Test |
|---|---|
| CSP, frame, MIME, referrer, COOP, permissions headers; HSTS only over HTTPS | `WebSecurityTest.securityHeadersAreSetOnPages`, `...cspHasNoUnsafeDirectives`, `...hstsIsSentOnlyOverHttps`; real Tomcat headers in `hardened-demo.txt` |
| CSRF cookie `Secure`, `SameSite=Strict`, readable by page scripts | `CsrfCookieTest` |
| No inline scripts, handlers or styles; no generated inline handlers; no `eval` | `StaticSourcePolicyTest.pagesHaveNoInlineScriptsHandlersOrStyles`, `...scriptsDoNotGenerateInlineHandlersOrStorePrivateKeysAsText` |
| Private key not extractable; not in web storage | `StaticSourcePolicyTest`; browser check in `hardened-demo.txt` (`exportKey` → `InvalidAccessError`) |
| Stored XSS payload rendered as text | Browser check in `hardened-demo.txt` (baseline: executed) |

### Information disclosure and logging — ASVS V16

| Requirement | Test |
|---|---|
| SQL internals never returned; business errors mapped by number | `WebSecurityTest.databaseInternalsAreNotReturnedToClients` |
| Health check reveals nothing on failure | `WebSecurityTest.healthIsAnonymousAndMinimal` |
| No passwords in logs or audit rows | `AuthenticationIT.logsAndAuditRowsDoNotContainPasswords`, `DtoValidationTest.loginToStringNeverContainsThePassword` |
| Request ids cannot inject log lines | `WebSecurityTest.requestIdIsReturnedAndUnsafeIncomingIdsAreReplaced` |
| Passwords never serialized | `DtoValidationTest.studentPasswordIsWriteOnlyAndUsernameRequired` |

### Audit (repudiation)

| Requirement | Test |
|---|---|
| Changes audited with the session actor and request id; value not logged | `AuditAndTransportIT.sensitiveChangesAreAuditedWithTheSessionActorAndRequestId` |
| Denied operations and failed sign-ins audited | `AuditAndTransportIT.deniedOperationsAreAuditedToo`, `DatabasePermissionsIT.procedureLevelRoleCheck...` |
| The audit log cannot be modified, even by `db_owner`/`sa` | `DatabasePermissionsIT.auditLogIsAppendOnlyEvenForTheDatabaseOwner`, `runtimePrincipalCannotWriteTablesDirectly` |
| Direct DBA changes appear in SQL Server Audit | `AuditAndTransportIT.sqlServerAuditRecordsDirectDbaChangesOutsideTheApplication` |
| Grade history kept by the ledger | `IntegrityIT.ledgerHistoryRecordsDirectChangesToGrades` |
| Whole-database restore detected against an external digest; live database verifies | `LedgerDigestIT.liveDatabaseVerifiesAndARestoredOlderCopyIsDetected` |
| Runtime login cannot read ledger history or verify | `LedgerDigestIT.runtimePrincipalCannotReadLedgerHistoryOrVerify` |
| Administrator can read the log | `AuditAndTransportIT.administratorCanReadTheAuditLogThroughTheApi` |

### Transport (F11) — ASVS V12

| Requirement | Test |
|---|---|
| Application sessions are encrypted | `AuditAndTransportIT.applicationConnectionIsEncrypted` |
| Untrusted CA and wrong host name rejected | `AuditAndTransportIT.certificateFromAnUntrustedCaOrForTheWrongHostIsRejected` |
| TLS 1.2 only, forced encryption | `AuditAndTransportIT.serverConfigurationRestrictsTlsAndEveryTcpConnectionIsEncrypted` (configuration check plus no unencrypted TCP sessions; the TDS-wrapped handshake was not probed with old protocol versions) |
| No `trustServerCertificate=true`, no credentials in committed configuration | `StaticSourcePolicyTest.committedConfigurationContainsNoCredentialsOrDisabledCertificateValidation` |

### Secrets (F8) and supply chain (F9)

| Requirement | Check |
|---|---|
| No secrets in history or working tree (beyond the documented historical exceptions) | CI `secret-scan`: gitleaks on full history |
| The rules detect the credential shapes that leaked, and do not fire on legitimate configuration | CI `secret-scan` self-test: `gitleaks-fixtures` must yield exactly the 4 custom rules (exit 1); `gitleaks-fixtures-negative` must yield 0 findings (exit 0). A mutated configuration missing one rule was shown to fail the step |
| No known vulnerable runtime dependency | CI `dependency-scan`: OSV-Scanner on the CycloneDX SBOM |
| No fixable HIGH/CRITICAL in the image; no HIGH/CRITICAL Dockerfile misconfiguration | CI `container-scan`: Trivy image and config |
| No high-severity SAST result without a reviewed exception | CI `codeql` + `scripts/sarif-gate.sh` |

## Retired coursework tests

`Lab04ContractTest` (12 text checks) asserted the coursework contract: a SHA-1 `@MK` login parameter, `VARCHAR(MAX)` public-key columns, and specific strings in the JS and SQL. The hardened design replaces that contract on purpose, so those assertions would now fail by design rather than because of a regression. The file is kept for reference in `security/repro/baseline/`.

| Coursework assertion | What replaces it |
|---|---|
| Login procedure compares `MK VARBINARY` | Server-side Argon2id (`AuthenticationIT`), no client hash (`StaticSourcePolicyTest.clientNoLongerHashesPasswords`) |
| No `HASHBYTES`/`ENCRYPTBYASYMKEY` in procedures | `StaticSourcePolicyTest.hardenedProceduresAvoidDynamicSqlAndTheSpPrefix` (asymmetric functions) |
| Grade payload binds `masv/mahp/manv` | Kept in `grades.js` as a second layer; the primary control is the signature (`IntegrityIT`) |
| `PUBKEY VARCHAR(MAX)` | Kept in `10_schema.sql`; keys are canonicalised and length-checked (`RsaPublicKeysTest`) |

`SessionUtilsTest` (2) and `BinaryCodecTest` (3) were removed together with the classes they tested. Session handling is now Spring Security's and is covered by the web and integration tests.
