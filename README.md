# CSC15002 Database Security - Lab 4

This repository contains the existing Lab 3 web application, upgraded in place to Lab 4.

Implementation note:
- The real repository is a Spring Boot + HTML/CSS/JavaScript application.
- The lab prompt mentioned C#, but this codebase is not a C# solution.
- Lab 4 was integrated into the existing repository instead of rewriting the project into a different stack.

## 1. Repository Audit Summary

The current solution is a single Spring Boot application with SQL Server stored procedures.

Main areas:
- Backend: `src/main/java/com/lab3/dbsecurity`
- Frontend: `src/main/resources/static`
- SQL scripts: `database/`
- Tests: `src/test/java/com/lab3/dbsecurity`
- Runtime config: `src/main/resources/application.properties`

Relevant modules:
- UI layer: static HTML/CSS/JS pages under `src/main/resources/static`
- Controller layer: `controller/`
- Service layer: `service/`
- Data access layer: `repository/`
- DTOs/models: `dto/`, `model/`
- Session/auth: `security/`
- SQL setup: `database/01` to `database/09`

Existing Lab 3 coverage that was preserved:
- Employee login
- Class management
- Student management by class
- Ownership checks for managed classes
- Grade entry

Lab 4 changes in this upgrade:
- Password hashing moved to the client
- Employee salary encryption moved to the client
- Grade encryption moved to the client
- Salary and grade decryption moved to the client
- SQL Server now stores and returns ciphertext as-is for Lab 4 flows

## 2. Architecture

Backend:
- Spring Boot 3
- Java 17
- Maven
- `JdbcTemplate` + `SimpleJdbcCall`
- Session-based auth with `HttpSession`
- Stored procedures for business flows

Frontend:
- Static HTML
- Reusable CSS in `assets/css/main.css`
- Vanilla JavaScript in `assets/js/*`
- Web Crypto API for client-side SHA1 and RSA-OAEP

Database:
- SQL Server
- Database name: `QLSVNhom`

## 3. Lab 4 Decisions and Assumptions

### 3.1 Spec inconsistency resolution

The Lab 4 text contains some copy/paste inconsistencies. The implementation uses these low-risk resolutions:
- Procedures named for `NHANVIEN` are implemented against `NHANVIEN`, even if some wording elsewhere mentions `SINHVIEN`.
- The required login/select contract is implemented as `SP_SEL_PUBLIC_ENCRYPT_NHANVIEN(TENDN, MK)`.
- After login succeeds, the application keeps using `MANV` in the session for ownership checks and screen routing.
- Lab 4 is implemented on the shared `QLSVNhom` database from Lab 3.
- The existing Spring Boot repository was extended directly instead of replaced.

### 3.2 Password hash compatibility

The browser now computes SHA1 over UTF-16LE bytes.

Reason:
- this matches SQL Server `HASHBYTES('SHA1', N'...')` semantics for `NVARCHAR`
- it keeps seeded accounts and newly created employees byte-compatible

### 3.3 Key storage

- Public key: stored in `NHANVIEN.PUBKEY`
- Private key: never stored in SQL Server
- Private key is kept only in the current browser session and downloaded immediately as a PEM backup when a new employee is created
- The dashboard provides explicit import, export, and clear-key controls for the current employee
- Private-key import accepts the PEM exported by this app even if the file uses LF, CRLF, leading/trailing spaces, UTF-8 BOM, or a `data:` URL wrapper
- Encrypted PEM files with the header `-----BEGIN ENCRYPTED PRIVATE KEY-----` are rejected with a clear message because this lab implementation currently supports only the unencrypted Lab 04 PEM exported by the browser
- Public-key parsing for salary and grade encryption uses the same shared PEM/base64 normalization logic, so client-side RSA no longer calls `atob()` on raw PEM text
- If the matching private key is not available in the current browser session, the UI shows the encrypted state and does not invent decrypted values
- For lab purposes, the private key is kept client-side only. In production, it should be protected with secure storage or an encrypted PEM/passphrase workflow.

## 4. Database Model Used by This Application

Tables used by the app:
- `NHANVIEN(MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)`
- `LOP(MALOP, TENLOP, MANV)`
- `SINHVIEN(MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, MATKHAU)`
- `HOCPHAN(MAHP, TENHP, SOTC)`
- `BANGDIEM(MASV, MAHP, DIEMTHI)`

Lab 4 storage rules:
- `NHANVIEN.LUONG`: client-encrypted ciphertext in `VARBINARY(MAX)`
- `NHANVIEN.MATKHAU`: client-generated SHA1 hash bytes in `VARBINARY(MAX)`
- `NHANVIEN.PUBKEY`: client-generated public key in single-line PEM format stored as `VARCHAR(MAX)`
- Note: RSA 2048 PEM can exceed legacy short column sizes such as `VARCHAR(500)`, so the active Lab 4 schema uses `VARCHAR(MAX)` for `PUBKEY`
- `BANGDIEM.DIEMTHI`: client-encrypted ciphertext in `VARBINARY(MAX)`

## 5. SQL Scripts

Files:
- `database/01_create_database.sql`
- `database/02_create_tables.sql`
- `database/03_seed_data.sql`
- `database/04_stored_procedures_part_c_support.sql`
- `database/05_stored_procedures_part_d.sql`
- `database/06_lab4_client_side_crypto_upgrade.sql`
- `database/07_fix_nhanvien_pubkey_varchar_max.sql`
- `database/08_fix_lab4_grade_procedures_no_mk.sql`
- `database/09_lab4_public_key_repair_flow.sql`

### 5.1 When to use each script

Use this path if you already have the Lab 3 database and want to upgrade it to Lab 4:
1. `database/06_lab4_client_side_crypto_upgrade.sql`
2. `database/04_stored_procedures_part_c_support.sql`
3. `database/05_stored_procedures_part_d.sql`
4. `database/03_seed_data.sql`

If your existing Lab 4 database already works except for employee insert failing with
`String or binary data would be truncated ... NHANVIEN.PUBKEY`, run:
1. `database/07_fix_nhanvien_pubkey_varchar_max.sql`
2. `database/05_stored_procedures_part_d.sql`

If your existing Lab 4 database still contains employees with broken or truncated public keys, run:
1. `database/07_fix_nhanvien_pubkey_varchar_max.sql`
2. `database/09_lab4_public_key_repair_flow.sql`
3. `database/05_stored_procedures_part_d.sql`

If your existing Lab 4 database shows
`Procedure or function 'SP_GET_GRADES_BY_MASV' expects parameter '@MK', which was not supplied`, run:
1. `database/08_fix_lab4_grade_procedures_no_mk.sql`
2. `database/05_stored_procedures_part_d.sql`

Use this path if you want a clean rebuild from scratch:
1. `database/01_create_database.sql`
2. `database/02_create_tables.sql`
3. `database/04_stored_procedures_part_c_support.sql`
4. `database/05_stored_procedures_part_d.sql`
5. `database/03_seed_data.sql`

### 5.2 What the scripts do

- `01`: creates `QLSVNhom`
- `02`: creates the Lab 4-compatible schema
- `03`: loads sample employees, classes, students, and courses
- `04`: keeps support procedures for earlier lab parts
- `05`: creates the Lab 4 procedures used by the web app
- `06`: upgrades an existing Lab 3 database to the Lab 4 column sizes/types without deleting existing grade rows
- `07`: targeted migration that expands `NHANVIEN.PUBKEY` to `VARCHAR(MAX)` for existing databases
- `08`: targeted migration that recreates the active Lab 4 grade procedures without any `@MK` decryption parameter
- `09`: targeted repair helper that recreates the public-key update procedure and prints diagnostics for invalid/truncated employee keys

## 6. Stored Procedures Used by the Web App

Authentication and employee procedures:
- `SP_INS_PUBLIC_ENCRYPT_NHANVIEN`
- `SP_SEL_PUBLIC_ENCRYPT_NHANVIEN`
- `SP_SEL_NHANVIEN_BY_MANV`
- `SP_SEL_ALL_NHANVIEN`
- `SP_UPDATE_NHANVIEN_PUBLIC_KEY`

Class procedures:
- `SP_GET_CLASSES_BY_MANV`
- `SP_INSERT_CLASS`
- `SP_UPDATE_CLASS`
- `SP_DELETE_CLASS`

Student procedures:
- `SP_GET_STUDENTS_BY_MALOP`
- `SP_INSERT_STUDENT`
- `SP_UPDATE_STUDENT`
- `SP_DELETE_STUDENT`

Course and grade procedures:
- `SP_GET_ALL_COURSES`
- `SP_GET_GRADES_BY_MASV`
- `SP_UPSERT_GRADE`

Lab 4 rules enforced by these procedures:
- SQL no longer performs RSA encryption or decryption for employee salary or grades
- SQL stores client-generated ciphertext directly
- SQL returns ciphertext directly
- Ownership checks still run in SQL for class, student, and grade access
- `SP_INS_PUBLIC_ENCRYPT_NHANVIEN` now accepts `@PUB VARCHAR(MAX)` so full RSA public-key PEM values are stored without truncation
- `SP_GET_GRADES_BY_MASV` now uses only `@MASV` and `@MANV`; it never requires a password/hash parameter and never decrypts `DIEMTHI` in SQL Server

## 7. Real Environment Configuration

Default datasource settings in this repository:
- Host: `<sql-server-host>`
- Port: `1433`
- Database: `QLSVNhom`
- Username: `<redacted>`
- Password: `<redacted>`
- `encrypt=true`
- `trustServerCertificate=true`

Default JDBC URL:
```properties
jdbc:sqlserver://<sql-server-host>:1433;databaseName=QLSVNhom;encrypt=true;trustServerCertificate=true
```

Files:
- `src/main/resources/application.properties`
- `src/main/resources/application-example.properties`

You can override them with standard Spring environment variables:
- `SPRING_DATASOURCE_URL`
- `SPRING_DATASOURCE_USERNAME`
- `SPRING_DATASOURCE_PASSWORD`

## 8. Seed Data

Seeded employee accounts:
- `andrewCarter / nv001pass`
- `bellaMorgan / nv002pass`

Seeded classes:
- `L001`, `L002` owned by `NV001`
- `L003`, `L004` owned by `NV002`

Seeded students:
- `SV001` to `SV012`

Seeded courses:
- `HP001` Database Fundamentals
- `HP002` Database Security
- `HP003` Java Programming
- `HP004` Computer Networks
- `HP005` Operating Systems

Important note about seeded employees:
- the repository seeds only public keys for `NV001` and `NV002`
- their private keys are not available in your browser
- you can sign in with them and use the app
- but salary and grade decryption for those seeded users will remain unavailable unless you have the matching private key
- to see successful client-side decryption in the UI, create a new employee in the same browser session

## 9. How Lab 4 Works in This App

### 9.1 Employee login
- user enters `TENDN` and plaintext password in the browser
- browser hashes the password with SHA1
- backend sends only hash bytes to `SP_SEL_PUBLIC_ENCRYPT_NHANVIEN`
- SQL authenticates by comparing stored hash bytes directly
- after authentication, backend loads the richer employee record through `SP_SEL_NHANVIEN_BY_MANV`

### 9.2 Employee creation
When creating a new employee:
- browser generates an RSA-OAEP 2048 key pair
- browser hashes the password with SHA1
- browser encrypts salary using the generated public key
- backend calls `SP_INS_PUBLIC_ENCRYPT_NHANVIEN`
- SQL stores `LUONG`, `MATKHAU`, and `PUBKEY` exactly as received
- browser keeps the private key only for the current session and downloads a PEM backup

### 9.3 Employee load
When loading employee information:
- SQL returns encrypted `LUONG`
- browser decrypts it only if the matching private key exists in the current browser session

### 9.4 Class and student management
- an employee sees only classes owned by that employee
- an employee can add, update, and delete only students in owned classes
- student passwords are hashed with SHA1 in the browser before create/update requests are submitted
- enforcement exists in UI flow, backend services, and SQL stored procedures

### 9.5 Grade entry
- browser encrypts `DIEMTHI` using the signed-in employee public key
- the encrypted payload contains `MASV`, `MAHP`, `MANV`, and `DIEMTHI`
- backend sends ciphertext bytes to `SP_UPSERT_GRADE`
- SQL stores ciphertext directly in `BANGDIEM.DIEMTHI`
- SQL returns `DIEMTHI` ciphertext directly from `SP_GET_GRADES_BY_MASV`
- browser decrypts after loading only if the matching private key exists in the current browser session
- after decryption, the browser verifies that the decrypted context still belongs to the current student/course/employee row; otherwise it shows `Integrity check failed`

## 10. How to Run the SQL Scripts

### 10.1 Using SQL Server Management Studio
Connect with:
- Server: `<sql-server-host>,1433`
- Authentication: SQL Server Authentication
- Username: `<redacted>`
- Password: `<redacted>`

Then open and execute the scripts in the order listed in section 5.

### 10.2 Using `sqlcmd`
Upgrade existing Lab 3 database:
```bash
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/06_lab4_client_side_crypto_upgrade.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/04_stored_procedures_part_c_support.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/05_stored_procedures_part_d.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/03_seed_data.sql
```

Clean rebuild:
```bash
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/01_create_database.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/02_create_tables.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/04_stored_procedures_part_c_support.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/05_stored_procedures_part_d.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/03_seed_data.sql
```

Existing database fix for stale grade procedure signature:
```bash
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/08_fix_lab4_grade_procedures_no_mk.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/05_stored_procedures_part_d.sql
```

Existing database fix for invalid/truncated employee public keys:
```bash
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/07_fix_nhanvien_pubkey_varchar_max.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/09_lab4_public_key_repair_flow.sql
sqlcmd -S <sql-server-host>,1433 -U <user> -P "$SQLCMDPASSWORD" -i database/05_stored_procedures_part_d.sql
```

Manual PUBKEY diagnostic check for old data:
```sql
SELECT
    MANV,
    TENDN,
    LEN(PUBKEY) AS PubKeyLength,
    LEFT(PUBKEY, 50) AS StartsWith,
    RIGHT(PUBKEY, 50) AS EndsWith
FROM NHANVIEN;
```

Important note:
- Changing `NHANVIEN.PUBKEY` to `VARCHAR(MAX)` prevents future truncation, but it does not repair rows that were already truncated before the migration.
- If an employee `PUBKEY` value is truncated or malformed, client-side grade encryption and salary decryption will fail for that employee.
- A valid RSA public key PEM must contain both `-----BEGIN PUBLIC KEY-----` and `-----END PUBLIC KEY-----`.
- In that case you must recreate or update that employee with a new full key pair.
- If the old truncated key was already used to encrypt `LUONG` or `DIEMTHI`, those ciphertext values must also be re-encrypted with the new valid key pair.

### 10.1 Public Key Repair / Invalid Key

Why the error happens:
- Older databases may still contain `PUBKEY` values that were truncated before the `VARCHAR(MAX)` migration.
- Some rows may contain fake placeholder data instead of a real RSA public key PEM.
- The browser must import `NHANVIEN.PUBKEY` as an RSA-OAEP SHA-256 public key before encrypting `DIEMTHI`, so malformed keys now fail fast instead of silently saving bad data.

What the app does now:
- Before encrypting a grade, the browser validates that the signed-in employee has a usable RSA public key.
- The Employee Management screen shows whether each employee row has a valid Lab 4 public key.
- The signed-in employee can use `Repair Key` / `Regenerate Key` on their own row to generate a new RSA-2048 key pair in the browser.
- The app updates only `NHANVIEN.PUBKEY` in SQL Server and immediately downloads the new private key PEM.

Important warning:
- Regenerating the key pair does not magically fix old ciphertext.
- Existing `LUONG` and `DIEMTHI` encrypted with the old key will be undecryptable with the new private key unless you re-encrypt them.
- Do not silently regenerate a key pair for an employee who still needs to decrypt old ciphertext unless you have a re-encryption plan.

Clean demo preparation:
1. Run `database/07_fix_nhanvien_pubkey_varchar_max.sql`
2. Run `database/09_lab4_public_key_repair_flow.sql`
3. Sign in as the employee you want to demo
4. Open Employee Management
5. On the signed-in employee row, click `Repair Key` or `Regenerate Key`
6. Save the downloaded private key PEM
7. Import that private key on Dashboard when needed
8. If you need a fully clean demo account with decryptable salary from the start, create a brand-new employee through the app and use that employee for class/student/grade demo data

## 11. How to Run the Application

Prerequisites:
- Java 17 or newer
- Maven Wrapper included in the repo
- SQL scripts already executed

Set Java:
```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 21 2>/dev/null || /usr/libexec/java_home -v 17)
export PATH="$JAVA_HOME/bin:$PATH"
```

Compile:
```bash
./mvnw -q -DskipTests compile
```

Run tests:
```bash
./mvnw -q -Dmaven.repo.local=/tmp/codex-m2 test
```

Start the app:
```bash
./mvnw -Dmaven.repo.local=/tmp/codex-m2 spring-boot:run
```

If `8081` is already in use:
```bash
./mvnw -Dmaven.repo.local=/tmp/codex-m2 spring-boot:run -Dspring-boot.run.arguments=--server.port=8082
```

Open:
- `http://localhost:8081/login.html`
- or `http://localhost:8082/login.html` if you changed the port

## 12. IntelliJ IDEA

Open the repository root as a Maven project.

Recommended settings:
- Project SDK: Java 17+
- Maven JDK: Java 17+
- Main class: `com.lab3.dbsecurity.DbSecurityApplication`

## 13. Manual Smoke Test Checklist

### 13.1 Seeded login
1. Open `login.html`
2. Sign in with `andrewCarter / nv001pass`
3. Confirm class list loads for `L001`, `L002`

### 13.2 Employee creation
1. Open Employee Management
2. Create a new employee
3. Confirm:
   - private key is downloaded
   - private key is available in the current browser session
   - employee appears in the employee list
   - the downloaded file uses the standard PKCS#8 PEM header `-----BEGIN PRIVATE KEY-----`

### 13.3 Salary decryption
1. Sign in as the newly created employee
2. Open Dashboard
3. Confirm salary is decrypted in the browser

### 13.4 Class management
1. Create a new class as the new employee
2. Confirm only the owner can see and modify it

### 13.5 Student restriction by class owner
1. Add a student to the new class
2. Try to add or view that class as a different employee
3. Confirm the request is rejected

### 13.6 Grade entry
1. Enter a grade for the new student
2. Confirm `BANGDIEM.DIEMTHI` stores ciphertext, not plaintext
3. Reload the grade page
4. Confirm the grade decrypts only when the matching private key is available
5. Confirm copying ciphertext across student/course rows results in `Integrity check failed`

### 13.7 Private key import
1. Create a new employee and keep the downloaded private key PEM
2. Sign out or clear the session key
3. Sign in again as that employee
4. Click `Import private key`
5. Select the PEM file exported by this app
6. Confirm the dashboard decrypts salary and the grade page decrypts `DIEMTHI`
7. If you intentionally select a wrong file, the UI should show a clear message such as:
   - `Invalid PEM file`
   - `This is not a PRIVATE KEY file.`
   - `Encrypted private key PEM is not supported yet. Please import the unencrypted Lab 04 private key PEM exported by this app.`
   - `The selected key does not match this employee.`
8. If grade encryption still fails for an old employee with a message like `The employee public key is invalid or truncated...`, run the PUBKEY length query above and recreate/update that employee key after applying the `VARCHAR(MAX)` migration

### 13.8 Public key repair for old employees
1. Sign in as an older employee whose `PUBKEY` is invalid or truncated
2. Open Employee Management
3. On the signed-in employee row, click `Repair Key` or `Regenerate Key`
4. Read and confirm the warning that old `LUONG/DIEMTHI` ciphertext encrypted with the old key may need re-encryption
5. Keep the downloaded private key PEM
6. Refresh Dashboard and confirm the employee row now shows `Valid Lab 04 key`
7. Re-enter any grade data that must be decryptable with the new key

## 14. SQL Profiler Guidance

SQL Profiler was not run in this environment, so no profiler evidence is claimed here.

To verify the grade-entry flow manually:
1. Open SQL Server Profiler on the SQL Server host
2. Trace these events:
   - `RPC:Completed`
   - `SP:StmtCompleted`
   - `SQL:BatchCompleted`
   - optionally `Exception`
3. Filter by database `QLSVNhom`
4. In the web app, enter a grade
5. Confirm you see execution of `SP_UPSERT_GRADE`
6. Confirm the stored parameter for `@DIEMTHI` is binary ciphertext, not plaintext score text

Expected conclusion:
- the browser encrypts the grade before submission
- SQL Server receives ciphertext bytes
- SQL Server stores ciphertext bytes directly in `BANGDIEM.DIEMTHI`
- no SQL-side RSA encryption or decryption occurs in the Lab 4 grade flow

## 15. Oral Defense Notes

### 15.1 Copy-ciphertext integrity attack
- An admin who copies ciphertext still cannot learn the plaintext without the matching private key.
- However, ciphertext copying can corrupt integrity if the encrypted payload is not bound to its row context.
- This implementation fixes that by encrypting a JSON payload containing `MASV`, `MAHP`, `MANV`, and `DIEMTHI`.
- After decryption, the browser verifies the context before displaying the score.
- If ciphertext is copied to the wrong row, the browser shows `Integrity check failed`.

### 15.2 Client-side vs server-side encryption
- This lab uses client-side encryption.
- The browser hashes passwords and encrypts salary/grades before they reach the backend.
- The Java backend and SQL Server only see ciphertext or hash bytes.
- SQL Profiler should therefore show binary ciphertext for `DIEMTHI`, not plaintext scores.

### 15.3 Password change and RSA keys
- RSA key pairs are generated only when creating an employee.
- Password change must update only the stored SHA1 password hash.
- Password change must not regenerate the RSA key pair, or old ciphertext may become undecryptable.
- This project does not implement employee password change yet; the correct future behavior is to keep the same key pair and, if needed, re-protect the same private key with a new passphrase on the client side.
- The private key never goes to the Java backend or SQL Server during import, export, storage, or decryption.

## 16. Files Changed for Lab 4

Key backend changes:
- `src/main/java/com/lab3/dbsecurity/repository/AuthRepository.java`
- `src/main/java/com/lab3/dbsecurity/service/AuthService.java`
- `src/main/java/com/lab3/dbsecurity/repository/EmployeeRepository.java`
- `src/main/java/com/lab3/dbsecurity/service/EmployeeService.java`
- `src/main/java/com/lab3/dbsecurity/controller/EmployeeController.java`
- `src/main/java/com/lab3/dbsecurity/repository/GradeRepository.java`
- `src/main/java/com/lab3/dbsecurity/service/GradeService.java`
- `src/main/java/com/lab3/dbsecurity/controller/GradeController.java`
- `src/main/java/com/lab3/dbsecurity/util/BinaryCodec.java`
- DTO/model updates under `dto/` and `model/`

Key frontend changes:
- `src/main/resources/static/login.html`
- `src/main/resources/static/dashboard.html`
- `src/main/resources/static/employees.html`
- `src/main/resources/static/grades.html`
- `src/main/resources/static/assets/js/crypto.js`
- `src/main/resources/static/assets/js/employees.js`
- `src/main/resources/static/assets/js/grades.js`
- `src/main/resources/static/assets/js/dashboard.js`

Key SQL changes:
- `database/02_create_tables.sql`
- `database/03_seed_data.sql`
- `database/04_stored_procedures_part_c_support.sql`
- `database/05_stored_procedures_part_d.sql`
- `database/06_lab4_client_side_crypto_upgrade.sql`

## 17. Verified During Implementation

The following were verified against the real SQL Server and the running application:
- `SP_SEL_PUBLIC_ENCRYPT_NHANVIEN` authenticates seeded accounts using `TENDN + MK(hash bytes)`
- employee creation stores client-encrypted salary and client-generated public key
- employee login works through the required Lab 04 select procedure contract
- salary decryption works on the client with the matching private key
- class creation works for the logged-in employee
- student creation works only for the class owner
- cross-employee student modification is rejected by the server/procedure path
- grade entry stores ciphertext in SQL Server
- fetched grade ciphertext decrypts correctly on the client with the matching private key and passes context verification
- encrypted database fields are stored as ciphertext bytes, not plaintext values

## 18. Remaining Limitations

- Seeded employees `NV001` and `NV002` do not have private keys in your browser, so their encrypted salary and grades cannot be decrypted in the UI unless you import the matching private key from elsewhere.
- The older Part C support procedures in `database/04_stored_procedures_part_c_support.sql` still accept plaintext passwords because they are legacy lab procedures outside the Lab 4 web UI flow. The Lab 4 web app itself hashes passwords in the browser before active requests.
- `06_lab4_client_side_crypto_upgrade.sql` preserves existing `BANGDIEM` rows. Older Lab 3 grade ciphertext may remain undecryptable in the Lab 4 browser flow until those grades are re-entered.
- Older Lab 4 grade rows created before context binding was added may decrypt to a legacy plaintext-only payload. The current browser will refuse to display those rows and show `Integrity check failed` until they are re-entered with the new context-bound ciphertext format.
