# CSC15002 - Database Security - Lab 03 Branch

This branch is the official Lab 03 submission path.

Technology stack:

- Java 17
- Spring Boot 3
- SQL Server
- Spring JDBC
- Static HTML/CSS/JavaScript frontend

This branch is intentionally server-side crypto oriented to match Lab 03.
It does not use the Lab 04 client-side encryption architecture as the official flow.

Environment note:

- the written Lab 03 handout says `RSA_512`
- the target SQL Server in the current environment is `Microsoft SQL Server 2022 Express`
- that server was verified to reject `CREATE ASYMMETRIC KEY ... WITH ALGORITHM = RSA_512` with `Incorrect syntax near 'RSA_512'`
- this runnable branch therefore uses `RSA_2048` while keeping the Lab 03 server-side encryption architecture unchanged

## 1. Lab 03 Scope Implemented

The official Lab 03 flow in this branch is:

- Database: `QLSVNhom`
- Required tables: `SINHVIEN`, `NHANVIEN`, `LOP`, `HOCPHAN`, `BANGDIEM`
- `NHANVIEN.MATKHAU` stores `HASHBYTES('SHA1', MK)`
- `NHANVIEN.LUONG` stores RSA-encrypted salary data
- `NHANVIEN.PUBKEY` stores the employee public-key name and is enforced as `PUBKEY = MANV`
- `SP_INS_PUBLIC_NHANVIEN` is the official employee insert procedure
- `SP_SEL_PUBLIC_NHANVIEN` is the official employee select/decrypt procedure
- `DIEMTHI` is encrypted in SQL Server using the currently logged-in employee's public key name
- the same signed-in employee can view grades because SQL Server decrypts `DIEMTHI` with that employee's `MK` stored in the current server session
- Class and student modifications are restricted to the employee who manages the class

## 2. Important Spec Choice

The Lab 03 handout contains contradictory examples around employee lookup.

This branch implements the written procedure intent for employee decryption:

- `SP_SEL_PUBLIC_NHANVIEN(@TENDN, @MK)`

Why this branch chooses that interpretation:

- it is the clearest written stored-procedure contract in the Lab 03 NHANVIEN section
- it keeps `MK` tied to both authentication and salary decryption
- it is the most defensible reading for oral defense and grading

Internally, once the employee logs in, the session still stores `MANV` so class ownership and grade encryption can continue to work.

## 3. Official SQL Files

The official Lab 03 SQL path is the `database/` folder.

Files:

- `database/01_create_database.sql`
- `database/02_create_tables.sql`
- `database/04_stored_procedures_part_c_support.sql`
- `database/05_stored_procedures_part_d.sql`
- `database/03_seed_data.sql`

Note:

- `SQL-refs/` is archival/reference material only.
- Graders should use the `database/` scripts listed above.

## 4. Exact SQL Execution Order

Run these scripts in this exact order:

1. `database/01_create_database.sql`
2. `database/02_create_tables.sql`
3. `database/04_stored_procedures_part_c_support.sql`
4. `database/05_stored_procedures_part_d.sql`
5. `database/03_seed_data.sql`

Why this order:

- `03_seed_data.sql` inserts employees through `SP_INS_PUBLIC_NHANVIEN`
- `03_seed_data.sql` inserts grade rows through `SP_UPSERT_GRADE`
- therefore the employee and grade procedures must exist before the seed script runs

## 5. What Each Script Does

### 01_create_database.sql

- creates `QLSVNhom`
- creates the database master key if needed

### 02_create_tables.sql

- creates `NHANVIEN`, `LOP`, `SINHVIEN`, `HOCPHAN`, `BANGDIEM`
- enforces `PUBKEY = MANV`

### 04_stored_procedures_part_c_support.sql

Creates the official Lab 03 NHANVIEN procedures:

- `SP_INS_PUBLIC_NHANVIEN`
- `SP_SEL_PUBLIC_NHANVIEN`

`SP_INS_PUBLIC_NHANVIEN`:

- input: `MANV, HOTEN, EMAIL, LUONGCB, TENDN, MK`
- hashes `MK` with SHA1 into `MATKHAU`
- creates one asymmetric key per employee
- encrypts `LUONGCB`
- stores `PUBKEY = MANV`

`SP_SEL_PUBLIC_NHANVIEN`:

- input: `TENDN, MK`
- authenticates with `HASHBYTES('SHA1', MK)`
- decrypts `LUONG` using `MK`
- returns `MANV, HOTEN, EMAIL, LUONGCB`

### 05_stored_procedures_part_d.sql

Creates the question (d) application procedures:

- class CRUD
- student CRUD
- course list
- grade list
- `SP_UPSERT_GRADE`

`SP_UPSERT_GRADE`:

- verifies the employee owns the student's class
- loads `PUBKEY` from `NHANVIEN`
- enforces `PUBKEY = MANV`
- encrypts `DIEMTHI` with `ENCRYPTBYASYMKEY`
- stores only encrypted `VARBINARY`

`SP_GET_GRADES_BY_MASV`:

- verifies class ownership
- requires the current employee password (`MK`)
- decrypts `DIEMTHI` with `DECRYPTBYASYMKEY`
- returns plaintext exam scores only for the signed-in employee who owns the class

### 03_seed_data.sql

- deletes old sample data
- removes stale sample keys
- inserts employees through `SP_INS_PUBLIC_NHANVIEN`
- inserts classes, students, courses
- inserts encrypted sample grades through `SP_UPSERT_GRADE`

## 6. Sample Employee Accounts

Official Lab 03 employee login uses `TENDN + MK`.

| TENDN | MK | MANV | Managed classes |
|---|---|---|---|
| `andrewCarter` | `nv001pass` | `NV001` | `L001`, `L002` |
| `bellaMorgan` | `nv002pass` | `NV002` | `L003`, `L004` |

Seeded student password:

- `sv@123`

## 7. Running the App

### 7.1 Configure Java

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 21 2>/dev/null || /usr/libexec/java_home -v 17)
export PATH="$JAVA_HOME/bin:$PATH"
```

### 7.2 Build

```bash
cp src/main/resources/application-example.properties src/main/resources/application.properties
./mvnw -DskipTests compile
```

### 7.3 Run tests

```bash
./mvnw test
```

### 7.4 Start the application

```bash
./mvnw spring-boot:run
```

Open:

- `http://localhost:8081/login.html`

## 8. How to Test the Lab 03 Flow

### Employee login and salary decryption

1. Log in with `andrewCarter / nv001pass`
2. The login flow calls `SP_SEL_PUBLIC_NHANVIEN`
3. The returned `LUONGCB` is already decrypted in SQL Server using `MK`
4. The dashboard should show:
   - `MANV = NV001`
   - `PUBKEY = NV001`
   - a numeric salary value, not ciphertext

### Class ownership restriction

1. Log in as `andrewCarter`
2. Open Class Management
3. You should only see classes `L001`, `L002`
4. You should not be able to manage students in `L003`, `L004`

### Grade encryption flow

1. Log in as `andrewCarter`
2. Open a student in class `L001` or `L002`
3. Enter or update a grade
4. The app sends plaintext score to the backend
5. SQL Server encrypts `DIEMTHI` in `SP_UPSERT_GRADE` using the current employee's public key name (`PUBKEY = MANV`)
6. Table `BANGDIEM` stores only encrypted `VARBINARY`

### Grade viewing flow

1. Log in with the employee's `TENDN + MK`
2. Open a student in one of that employee's classes
3. The app calls `SP_GET_GRADES_BY_MASV`
4. SQL Server checks ownership and decrypts `DIEMTHI` with the same employee `MK`
5. The grade table shows plaintext scores to the owning employee while `BANGDIEM` still stores ciphertext at rest

## 9. DB Verification Queries

### Verify employee public-key mapping

```sql
USE QLSVNhom;
GO
SELECT MANV, PUBKEY
FROM NHANVIEN;
```

Expected:

- `PUBKEY` must equal `MANV`

### Verify salary is encrypted in the table

```sql
USE QLSVNhom;
GO
SELECT MANV, DATALENGTH(LUONG) AS SalaryCipherBytes
FROM NHANVIEN;
```

Expected:

- `LUONG` is stored as binary ciphertext, not plaintext numeric text

### Verify grades are encrypted in the table

```sql
USE QLSVNhom;
GO
SELECT MASV, MAHP, DATALENGTH(DIEMTHI) AS GradeCipherBytes
FROM BANGDIEM;
```

Expected:

- `DIEMTHI` is stored as encrypted binary data

## 10. SQL Profiler Guidance

If you need to demonstrate the grade-entry flow with SQL Profiler:

1. Open SQL Server Profiler.
2. Connect to the SQL Server instance hosting `QLSVNhom`.
3. Trace these events:
   - `RPC:Completed`
   - `SQL:BatchCompleted`
   - `SP:StmtCompleted`
4. Filter by database name `QLSVNhom`.
5. In the app, perform one grade insert/update.
6. You should see a call to `SP_UPSERT_GRADE`.
7. The grade value enters SQL as plaintext procedure input, then SQL encrypts it with `ENCRYPTBYASYMKEY` before writing into `BANGDIEM`.

Expected conclusion:

- this Lab 03 branch uses server-side encryption for grades in SQL Server, not Lab 04 browser-side encryption.

## 11. Branch Identity

This branch is intended to be a coherent Lab 03 submission.

It intentionally does not treat any Lab 04 client-side encryption path as the official implementation.
