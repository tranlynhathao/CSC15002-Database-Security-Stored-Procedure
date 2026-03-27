# CSC15002 - Database Security - Lab 3 - Question (d)

## 1. Project Overview

This repository contains a complete Spring Boot web application for question (d) of Lab 3.

The database name used by this project is `QLSVNhom`.

Real SQL Server environment used for this repository:

- host: `100.106.171.100`
- port: `1433`
- SQL authentication username: `23127187`
- SQL authentication password: `23127187`
- `trustServerCertificate=true`

Fixed stack used in this project:

- Frontend: HTML, CSS, vanilla JavaScript
- Backend: Spring Boot MVC on Java 17+
- Build tool: Maven + Maven Wrapper
- Database: SQL Server
- Database access: Spring JDBC + SQL Server stored procedures
- Authentication: `HttpSession`

This project is ready to:

- open directly in IntelliJ IDEA as a Maven project
- configure with SQL Server through `application.properties`
- run locally with `mvnw` or IntelliJ
- build into a runnable JAR for deployment

## 2. Lab Scope Implemented

The repository implements the required flows for question (d):

1. Employee login using `MANV + MATKHAU`
2. Class management
3. Student management by class
4. Grade entry with `DIEMTHI` encrypted by the public key of the logged-in employee

Important alignment rules followed:

- Web login uses `MANV + MATKHAU`, not `TENDN`
- `TENDN` is still kept in `NHANVIEN` because it belongs to the lab schema
- Core business logic stays in stored procedures
- Password hashing uses SHA1 because the lab requires it
- Grade encryption uses SQL Server asymmetric key functions; on the target SQL Server 2022 instance the runnable script uses `RSA_2048` because `RSA_512` is rejected by `CREATE ASYMMETRIC KEY`

## 3. Folder Structure

```text
.
├── .mvn/
│   └── wrapper/
├── database/
│   ├── 01_create_database.sql
│   ├── 02_create_tables.sql
│   ├── 03_seed_data.sql
│   ├── 04_stored_procedures_part_c_support.sql
│   └── 05_stored_procedures_part_d.sql
├── mvnw
├── mvnw.cmd
├── pom.xml
├── README.md
├── src/
│   ├── main/
│   │   ├── java/com/lab3/dbsecurity/
│   │   └── resources/
│   └── test/
└── .gitignore
```

## 4. Domain Model and Assumptions

### 4.1 Adopted Database Model

This repository uses the following logical model:

- `NHANVIEN(MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)`
- `LOP(MALOP, TENLOP, MANV)`
- `SINHVIEN(MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, MATKHAU)`
- `HOCPHAN(MAHP, TENHP, SOTC)`
- `BANGDIEM(MASV, MAHP, DIEMTHI)`

The live `QLSVNhom` database used by this repository has a few physical-schema details that the scripts now match exactly:

- `NHANVIEN.EMAIL` is `VARCHAR(20)`
- `NHANVIEN.LUONG` is `VARBINARY(MAX)`
- `NHANVIEN.PUBKEY` is `VARCHAR(20)`
- `SINHVIEN.MALOP` is still used logically by the application, but the live database does not declare a foreign key from `SINHVIEN` to `LOP`

### 4.2 LOP Ambiguity Resolution

The lab PDF is inconsistent about `LOP`. To keep the project logically correct and compatible with question (d), this repository resolves the ambiguity as follows:

- `LOP` contains only `MALOP`, `TENLOP`, `MANV`
- `SINHVIEN.MALOP` links student to class
- `HOCPHAN` is a separate course table
- `BANGDIEM(MASV, MAHP, DIEMTHI)` stores one encrypted grade per student and course

This assumption is used consistently in:

- SQL scripts
- stored procedures
- backend repositories and services
- frontend flows

## 5. Security and Crypto Rules

### 5.1 Password Hashing

- Employee login uses `MANV + MATKHAU`
- SQL Server verifies passwords with `HASHBYTES('SHA1', @MATKHAU)`
- Employee and student passwords are stored as SHA1 hashes
- Plaintext passwords are not returned by the backend

### 5.2 Grade Encryption

- `BANGDIEM.DIEMTHI` is stored as `VARBINARY`
- Grade encryption is done inside SQL Server, not in Java or JavaScript
- `SP_UPSERT_GRADE` looks up `NHANVIEN.PUBKEY`
- `SP_UPSERT_GRADE` encrypts with `ENCRYPTBYASYMKEY(ASYMKEY_ID(PUBKEY), ...)`
- The public key used is always tied to the currently logged-in employee

Compatibility note for the real SQL Server instance:

- The target SQL Server 2022 instance rejects `RSA_512` and `RSA_1024` in `CREATE ASYMMETRIC KEY`
- The seed script therefore creates `RSA_2048` asymmetric keys while preserving the required SQL Server public-key encryption flow

## 6. Prerequisites

Install the following before setup:

- Java 17 or newer
- IntelliJ IDEA
- SQL Server 2019+ or SQL Server Express
- SQL Server Management Studio (recommended)
- Internet access for Maven dependency download on first run

Optional:

- Maven installed globally

Not required:

- Node.js
- Docker
- Gradle
- React/Vue/Angular

## 7. Step-by-Step Setup

### Step 1. Open the Project

If you already have the repository locally, go to the project root:

```bash
cd /path/to/CSC15002-Database-Security-Stored-Procedure
```

If you are opening it in IntelliJ IDEA:

1. Start IntelliJ IDEA.
2. Choose `Open`.
3. Select the project root folder.
4. Wait for IntelliJ to import `pom.xml`.

### Step 2. Verify Java Version

Check the Java version in your terminal:

```bash
java -version
./mvnw -version
```

You must see Java 17 or newer.

If needed on macOS:

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
export PATH="$JAVA_HOME/bin:$PATH"
```

Then verify again:

```bash
java -version
./mvnw -version
```

### Step 3. Start SQL Server

Make sure your SQL Server instance is running and reachable.

Configured SQL Server connection used by this project:

- host: `100.106.171.100`
- port: `1433`
- database: `QLSVNhom`
- SQL login: `23127187`
- SQL password: `23127187`
- `trustServerCertificate=true`

### Step 4. Run Database Scripts in Order

Open SQL Server Management Studio and execute these scripts in the exact order below:

1. [database/01_create_database.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/01_create_database.sql)
2. [database/02_create_tables.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/02_create_tables.sql)
3. [database/03_seed_data.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/03_seed_data.sql)
4. [database/04_stored_procedures_part_c_support.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/04_stored_procedures_part_c_support.sql)
5. [database/05_stored_procedures_part_d.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/05_stored_procedures_part_d.sql)

If your current `QLSVNhom` database already contains only question (a) and (b) schema objects, the minimum required order to fix login and make the web app usable is:

1. [database/03_seed_data.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/03_seed_data.sql)
2. [database/04_stored_procedures_part_c_support.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/04_stored_procedures_part_c_support.sql)
3. [database/05_stored_procedures_part_d.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/05_stored_procedures_part_d.sql)

Critical note:

- `SP_LOGIN` is created in `05_stored_procedures_part_d.sql`
- If the app shows `Could not find stored procedure 'SP_LOGIN'`, then `05_stored_procedures_part_d.sql` has not been executed on `QLSVNhom`

If your lab database `QLSVNhom` already exists and question (a) and (b) are complete, you can start from:

1. [database/03_seed_data.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/03_seed_data.sql)
2. [database/04_stored_procedures_part_c_support.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/04_stored_procedures_part_c_support.sql)
3. [database/05_stored_procedures_part_d.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/05_stored_procedures_part_d.sql)

What these scripts do:

- `01`: creates database `QLSVNhom` and the database master key
- `02`: creates tables and live-database constraints matching the real `QLSVNhom` schema
- `03`: clears existing table data, inserts deterministic seed data, creates employee asymmetric keys, and inserts demo encrypted grades
- `04`: provides support procedures for earlier lab parts
- `05`: creates the question (d) stored procedures used by this web app, including `SP_LOGIN`

Important:

- `03_seed_data.sql` is rerunnable and deletes existing rows from `BANGDIEM`, `SINHVIEN`, `HOCPHAN`, `LOP`, and `NHANVIEN` before reseeding
- `03_seed_data.sql` creates `PUBKEY_NV001` and `PUBKEY_NV002` on the target server

### Step 5. Configure Database Connection

Open [application.properties](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/src/main/resources/application.properties) and update these values:

```properties
spring.datasource.url=${SPRING_DATASOURCE_URL:jdbc:sqlserver://100.106.171.100:1433;databaseName=QLSVNhom;encrypt=true;trustServerCertificate=true}
spring.datasource.username=${SPRING_DATASOURCE_USERNAME:23127187}
spring.datasource.password=${SPRING_DATASOURCE_PASSWORD:23127187}
spring.datasource.driver-class-name=com.microsoft.sqlserver.jdbc.SQLServerDriver
```

A template is also provided at:

- [application-example.properties](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/src/main/resources/application-example.properties)

The repository already ships with these real values as defaults, so you can run it immediately unless you explicitly want to override them.

### Step 6. Run Tests

Run the lightweight backend tests:

```bash
./mvnw test
```

These tests do not require a live SQL Server instance.

### Step 7. Start the Application Locally

Run the app:

```bash
./mvnw spring-boot:run
```

When startup succeeds, open:

```text
http://localhost:8081
```

The root path redirects to:

```text
http://localhost:8081/login.html
```

## 8. Running from IntelliJ IDEA

### Step 1. Ensure Project SDK Is Correct

In IntelliJ IDEA:

1. Open `File > Project Structure`
2. Set `Project SDK` to Java 17 or newer
3. Set `Project language level` to match the selected JDK

### Step 2. Ensure Maven Uses Java 17+

In IntelliJ IDEA:

1. Open `Settings > Build, Execution, Deployment > Build Tools > Maven`
2. Set Maven JDK to Java 17 or newer

### Step 3. Run the Main Class

Run:

- [DbSecurityApplication.java](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/src/main/java/com/lab3/dbsecurity/DbSecurityApplication.java)

## 9. Sample Accounts

Use these employee accounts after seeding the database:

| MANV | Password | Managed classes | Public key |
|---|---|---|---|
| `NV001` | `nv001pass` | `L001`, `L002` | `PUBKEY_NV001` |
| `NV002` | `nv002pass` | `L003`, `L004` | `PUBKEY_NV002` |

Seeded data summary:

- `NHANVIEN`: 2 employees
- `LOP`: 4 classes
- `SINHVIEN`: 12 students
- `HOCPHAN`: 5 courses
- `BANGDIEM`: 8 encrypted demo grade rows
- seeded student password: `sv@123`

Reference usage note:

- The bundled `Lab-3-c-sharp` repository was used only as a reference for sample data shape, account patterns, and encryption seeding style.
- The current Spring Boot repository and the real database name `QLSVNhom` are the source of truth.

## 10. Step-by-Step Feature Walkthrough

### 10.1 Login

1. Open `/login.html`
2. Enter `MANV`
3. Enter `MATKHAU`
4. Submit login form
5. The app creates an HTTP session if credentials are correct

### 10.2 Dashboard

1. After login, the app opens `dashboard.html`
2. The page loads employee info from `/api/auth/me`
3. The page shows class count, student count, course count, and `PUBKEY`

### 10.3 Class Management

1. Open `classes.html`
2. View only classes owned by the logged-in employee
3. Create a new class
4. Update a class name
5. Delete a class if it has no students

### 10.4 Student Management

1. Open a class from the class list
2. View students in that class only
3. Add a student to that class
4. Update student information
5. Delete a student from that class

### 10.5 Grade Entry

1. Open a student from the student list
2. Choose a course
3. Enter `DIEMTHI`
4. Save the grade
5. SQL Server encrypts the grade before storage

## 11. Build the Deployable JAR

To create a runnable JAR:

```bash
./mvnw clean package
```

After a successful build, the JAR will be created in `target/`.

Expected file name:

```text
target/dbsecurity-1.0.0.jar
```

## 12. Step-by-Step Deployment

This project is a standard Spring Boot monolith. The simplest deployment is to build the JAR and run it on a machine that can access SQL Server.

### 12.1 Deployment Requirements

The target machine must have:

- Java 17 or newer
- network access to the SQL Server instance
- the correct database scripts already executed on SQL Server
- an `application.properties` file with valid DB credentials

### 12.2 Deployment Steps

#### Step 1. Build the JAR

On the build machine:

```bash
./mvnw clean package
```

#### Step 2. Copy the JAR to the Server

Copy this file to the deployment machine:

```text
target/dbsecurity-1.0.0.jar
```

#### Step 3. Prepare Configuration on the Server

Create or copy an `application.properties` file for the server environment.

Minimum required properties:

```properties
server.port=8080
spring.datasource.url=${SPRING_DATASOURCE_URL:jdbc:sqlserver://100.106.171.100:1433;databaseName=QLSVNhom;encrypt=true;trustServerCertificate=true}
spring.datasource.username=${SPRING_DATASOURCE_USERNAME:23127187}
spring.datasource.password=${SPRING_DATASOURCE_PASSWORD:23127187}
spring.datasource.driver-class-name=com.microsoft.sqlserver.jdbc.SQLServerDriver
```

#### Step 4. Start the Application on the Server

If the configuration file is next to the JAR in the same folder:

```bash
java -jar dbsecurity-1.0.0.jar
```

If the configuration file is in a separate directory:

```bash
java -jar dbsecurity-1.0.0.jar --spring.config.location=file:./application.properties
```

#### Step 5. Verify the Deployment

Open the deployed URL:

```text
http://<server-host>:8080
```

Then verify:

- login page loads
- employee login works
- class list loads
- student management works
- grade entry saves encrypted data

## 13. Deployment Options

### Option A. Run on a Different Port

If `8080` is already occupied:

```bash
java -jar dbsecurity-1.0.0.jar --server.port=8081
```

Or with Maven during local testing:

```bash
./mvnw spring-boot:run -Dspring-boot.run.arguments=--server.port=8081
```

### Option B. Run in Background on Linux/macOS

```bash
nohup java -jar dbsecurity-1.0.0.jar > app.log 2>&1 &
```

### Option C. Run as a systemd Service on Linux

Example service file:

```ini
[Unit]
Description=Lab 3 Question D Spring Boot App
After=network.target

[Service]
User=your-user
WorkingDirectory=/opt/dbsecurity
ExecStart=/usr/bin/java -jar /opt/dbsecurity/dbsecurity-1.0.0.jar --spring.config.location=file:/opt/dbsecurity/application.properties
SuccessExitStatus=143
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable dbsecurity
sudo systemctl start dbsecurity
sudo systemctl status dbsecurity
```

## 14. API Summary

### Authentication

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`

### Class Management

- `GET /api/classes`
- `POST /api/classes`
- `PUT /api/classes/{malop}`
- `DELETE /api/classes/{malop}`

### Student Management

- `GET /api/classes/{malop}/students`
- `POST /api/classes/{malop}/students`
- `PUT /api/classes/{malop}/students/{masv}`
- `DELETE /api/classes/{malop}/students/{masv}`

### Courses and Grades

- `GET /api/courses`
- `GET /api/grades?masv=...`
- `POST /api/grades`

## 15. Main Stored Procedures Used by the Web App

### Authentication

- `SP_LOGIN`
- `SP_GET_CURRENT_EMPLOYEE`

### Class Management

- `SP_GET_CLASSES_BY_MANV`
- `SP_INSERT_CLASS`
- `SP_UPDATE_CLASS`
- `SP_DELETE_CLASS`

### Student Management

- `SP_GET_STUDENTS_BY_MALOP`
- `SP_INSERT_STUDENT`
- `SP_UPDATE_STUDENT`
- `SP_DELETE_STUDENT`

### Courses and Grades

- `SP_GET_ALL_COURSES`
- `SP_GET_GRADES_BY_MASV`
- `SP_UPSERT_GRADE`
- `SP_DECRYPT_GRADE`

## 16. Troubleshooting

### 16.1 Java Version Error

If you see an error like this:

```text
... compiled by a more recent version of the Java Runtime ...
```

then Maven or IntelliJ is still using the wrong JDK.

Check:

```bash
java -version
./mvnw -version
```

Set Java 17+ on macOS:

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
export PATH="$JAVA_HOME/bin:$PATH"
```

### 16.2 Port 8080 Already in Use

If startup fails with:

```text
Port 8080 was already in use
```

Find the process:

```bash
lsof -nP -iTCP:8080 -sTCP:LISTEN
```

Kill it:

```bash
kill -9 <PID>
```

Or run this app on another port:

```bash
./mvnw spring-boot:run -Dspring-boot.run.arguments=--server.port=8081
```

### 16.3 Cannot Connect to SQL Server

Check these items:

- SQL Server service is running
- hostname and port are correct
- username and password are correct
- firewall allows the connection
- `application.properties` matches the actual SQL Server instance
- all SQL scripts ran successfully

### 16.4 Login Fails for All Accounts

Check:

- `03_seed_data.sql` was executed
- `05_stored_procedures_part_d.sql` was executed
- you are logging in with `MANV`, not `TENDN`
- sample account passwords were not changed

### 16.5 Error: Could Not Find Stored Procedure `SP_LOGIN`

Cause:

- the database has only question (a) and (b) schema objects
- `05_stored_procedures_part_d.sql` was never executed on `QLSVNhom`

Fix:

1. Run [database/03_seed_data.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/03_seed_data.sql)
2. Run [database/04_stored_procedures_part_c_support.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/04_stored_procedures_part_c_support.sql)
3. Run [database/05_stored_procedures_part_d.sql](/Volumes/SS990PRO/HCMUS/3_Knowledge_Engineering/CSC15002-Database_Security/Lab3/CSC15002-Database-Security-Stored-Procedure/database/05_stored_procedures_part_d.sql)
4. Restart the Spring Boot app

## 17. Manual Verification Checklist

### Authentication

- [ ] Login with `NV001 / nv001pass`
- [ ] Login with `NV002 / nv002pass`
- [ ] Wrong password returns a clear error
- [ ] Non-existent `MANV` returns a clear error
- [ ] Logout clears the session

### Class Management

- [ ] `NV001` sees only `L001`, `L002`
- [ ] `NV002` sees only `L003`, `L004`
- [ ] Create class works
- [ ] Update class works
- [ ] Delete class is blocked when students still exist

### Student Management

- [ ] Student list loads by selected class
- [ ] Add student works only for owned class
- [ ] Update student works only for owned class
- [ ] Delete student works only for owned class
- [ ] Cross-class or cross-owner changes are rejected

### Grade Entry

- [ ] Grade entry works only for students in owned classes
- [ ] Invalid grades are rejected
- [ ] `DIEMTHI` is stored as encrypted binary
- [ ] Grade display page never exposes plaintext stored values

## 18. Notes for Submission

This repository intentionally stays close to the lab spec.

What it does not replace:

- no React/Vue/Angular frontend
- no JPA/Hibernate replacing stored procedure logic
- no alternative crypto model replacing SHA1 or SQL Server asymmetric-key encryption
- no unnecessary microservice split
