-- ============================================================
-- 20_procedures.sql  (run as dbsec_migrator)
--
-- Conventions
--   * @ACTOR is the authenticated employee id taken by the application from its server-side
--     security context (never from the request body). The database trusts the runtime principal
--     to assert it; see docs/security/THREAT_MODEL.md (compromised application process).
--   * Errors are raised with fixed numbers so the application maps them by number, not by text:
--       50400 invalid input   50403 forbidden   50404 not found   50409 conflict
--     Messages are written for end users and contain no SQL Server internals.
--   * Every state change, and every denied attempt, is written to the append-only AUDIT_LOG
--     by the same procedure.
--   * No dynamic SQL, no cross-database access: all access relies on ownership chaining from
--     dbo procedures to dbo tables, so the runtime principal needs no table permissions.
-- ============================================================
USE QLSVNhom;
GO

-- ---------- internal helper (not granted to the runtime principal) ----------
CREATE OR ALTER PROCEDURE dbo.USP__AUDIT
    @ACTOR       VARCHAR(20),
    @ACTION      VARCHAR(64),
    @TARGET_TYPE VARCHAR(32),
    @TARGET_ID   NVARCHAR(100),
    @OUTCOME     VARCHAR(16),
    @REQUEST_ID  VARCHAR(64),
    @DETAIL      NVARCHAR(400) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO dbo.AUDIT_LOG (ACTOR_MANV, ACTION, TARGET_TYPE, TARGET_ID, OUTCOME, REQUEST_ID, DETAIL)
    VALUES (@ACTOR, @ACTION, @TARGET_TYPE, @TARGET_ID, @OUTCOME, @REQUEST_ID, @DETAIL);
END
GO

-- ---------- health ----------
CREATE OR ALTER PROCEDURE dbo.USP_HEALTH_PING
AS
BEGIN
    SET NOCOUNT ON;
    SELECT CAST(1 AS INT) AS OK;
END
GO

-- ---------- authentication ----------
-- Returns zero rows for an unknown username; the application treats both cases identically.
CREATE OR ALTER PROCEDURE dbo.USP_AUTH_GET_CREDENTIAL
    @TENDN NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT MANV, VAITRO, IS_ACTIVE, PASSWORD_HASH, LEGACY_SHA1
    FROM dbo.NHANVIEN
    WHERE TENDN = @TENDN;
END
GO

-- Replaces a coursework SHA-1 digest with an Argon2id hash after the user proved knowledge of the
-- plaintext password. Compare-and-swap on the old digest prevents a race with a concurrent change.
CREATE OR ALTER PROCEDURE dbo.USP_AUTH_UPGRADE_LEGACY_PASSWORD
    @MANV            VARCHAR(20),
    @EXPECTED_LEGACY VARBINARY(20),
    @PASSWORD_HASH   VARCHAR(255),
    @REQUEST_ID      VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    UPDATE dbo.NHANVIEN
    SET PASSWORD_HASH = @PASSWORD_HASH, LEGACY_SHA1 = NULL, PASSWORD_CHANGED_AT = SYSUTCDATETIME()
    WHERE MANV = @MANV AND LEGACY_SHA1 = @EXPECTED_LEGACY AND PASSWORD_HASH IS NULL;
    IF @@ROWCOUNT = 1
        EXEC dbo.USP__AUDIT @MANV, 'AUTH.PASSWORD_MIGRATED', 'EMPLOYEE', @MANV, 'SUCCESS', @REQUEST_ID, N'legacy SHA-1 digest replaced by Argon2id';
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_AUTH_CHANGE_PASSWORD
    @ACTOR         VARCHAR(20),
    @PASSWORD_HASH VARCHAR(255),
    @REQUEST_ID    VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF @PASSWORD_HASH IS NULL OR LEFT(@PASSWORD_HASH, 10) <> '$argon2id$'
        THROW 50400, N'Password hash format is invalid.', 1;
    UPDATE dbo.NHANVIEN
    SET PASSWORD_HASH = @PASSWORD_HASH, LEGACY_SHA1 = NULL, PASSWORD_CHANGED_AT = SYSUTCDATETIME()
    WHERE MANV = @ACTOR AND IS_ACTIVE = 1;
    IF @@ROWCOUNT <> 1
        THROW 50404, N'Employee does not exist.', 1;
    EXEC dbo.USP__AUDIT @ACTOR, 'AUTH.PASSWORD_CHANGED', 'EMPLOYEE', @ACTOR, 'SUCCESS', @REQUEST_ID, NULL;
END
GO

-- ---------- employees ----------
-- Creates the first administrator. Refuses once any administrator exists.
CREATE OR ALTER PROCEDURE dbo.USP_EMP_BOOTSTRAP_ADMIN
    @MANV          VARCHAR(20),
    @HOTEN         NVARCHAR(100),
    @EMAIL         VARCHAR(100),
    @TENDN         NVARCHAR(100),
    @PASSWORD_HASH VARCHAR(255),
    @REQUEST_ID    VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    IF EXISTS (SELECT 1 FROM dbo.NHANVIEN WITH (UPDLOCK, HOLDLOCK) WHERE VAITRO = 'ADMIN')
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50409, N'An administrator already exists.', 1;
    END
    IF @PASSWORD_HASH IS NULL OR LEFT(@PASSWORD_HASH, 10) <> '$argon2id$'
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50400, N'Password hash format is invalid.', 1;
    END
    INSERT INTO dbo.NHANVIEN (MANV, HOTEN, EMAIL, TENDN, VAITRO, PASSWORD_HASH, PASSWORD_CHANGED_AT)
    VALUES (@MANV, @HOTEN, @EMAIL, @TENDN, 'ADMIN', @PASSWORD_HASH, SYSUTCDATETIME());
    EXEC dbo.USP__AUDIT NULL, 'EMPLOYEE.BOOTSTRAP_ADMIN', 'EMPLOYEE', @MANV, 'SUCCESS', @REQUEST_ID, NULL;
    COMMIT TRANSACTION;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_EMP_CREATE
    @ACTOR         VARCHAR(20),
    @MANV          VARCHAR(20),
    @HOTEN         NVARCHAR(100),
    @EMAIL         VARCHAR(100),
    @TENDN         NVARCHAR(100),
    @VAITRO        VARCHAR(16),
    @PASSWORD_HASH VARCHAR(255),
    @REQUEST_ID    VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND VAITRO = 'ADMIN' AND IS_ACTIVE = 1)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.CREATE', 'EMPLOYEE', @MANV, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have permission to manage employees.', 1;
    END
    IF @VAITRO NOT IN ('ADMIN', 'STAFF')
        THROW 50400, N'Role is invalid.', 1;
    IF @PASSWORD_HASH IS NULL OR LEFT(@PASSWORD_HASH, 10) <> '$argon2id$'
        THROW 50400, N'Password hash format is invalid.', 1;
    IF EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @MANV)
        THROW 50409, N'Employee ID already exists.', 1;
    IF EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE TENDN = @TENDN)
        THROW 50409, N'Username already exists.', 1;

    INSERT INTO dbo.NHANVIEN (MANV, HOTEN, EMAIL, TENDN, VAITRO, PASSWORD_HASH, PASSWORD_CHANGED_AT)
    VALUES (@MANV, @HOTEN, @EMAIL, @TENDN, @VAITRO, @PASSWORD_HASH, SYSUTCDATETIME());
    EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.CREATE', 'EMPLOYEE', @MANV, 'SUCCESS', @REQUEST_ID, @VAITRO;
END
GO

-- The signed-in employee's own profile, including their encrypted salary and registered public key.
CREATE OR ALTER PROCEDURE dbo.USP_EMP_GET_SELF
    @ACTOR VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT MANV, HOTEN, EMAIL, TENDN, VAITRO,
           LUONG, LUONG_VERSION, LUONG_KID, LUONG_SIG, LUONG_SET_BY,
           PUBKEY, PUBKEY_VERSION, PUBKEY_KID, PUBKEY_SIG
    FROM dbo.NHANVIEN
    WHERE MANV = @ACTOR AND IS_ACTIVE = 1;
END
GO

-- Administrator view of one employee: the registered public key (needed to encrypt a salary for
-- that employee) but not the salary ciphertext.
CREATE OR ALTER PROCEDURE dbo.USP_EMP_GET_FOR_ADMIN
    @ACTOR VARCHAR(20),
    @MANV  VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND VAITRO = 'ADMIN' AND IS_ACTIVE = 1)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.READ', 'EMPLOYEE', @MANV, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have permission to manage employees.', 1;
    END
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @MANV)
        THROW 50404, N'Employee does not exist.', 1;
    SELECT MANV, HOTEN, EMAIL, TENDN, VAITRO, IS_ACTIVE,
           LUONG_VERSION, PUBKEY, PUBKEY_VERSION, PUBKEY_KID, PUBKEY_SIG
    FROM dbo.NHANVIEN
    WHERE MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_EMP_LIST
    @ACTOR VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND VAITRO = 'ADMIN' AND IS_ACTIVE = 1)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.LIST', 'EMPLOYEE', NULL, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have permission to manage employees.', 1;
    END
    SELECT MANV, HOTEN, EMAIL, TENDN, VAITRO, IS_ACTIVE,
           CAST(CASE WHEN PUBKEY IS NULL THEN 0 ELSE 1 END AS BIT) AS HAS_PUBKEY,
           CAST(CASE WHEN LUONG IS NULL THEN 0 ELSE 1 END AS BIT) AS HAS_SALARY,
           CAST(CASE WHEN LEGACY_SHA1 IS NULL THEN 0 ELSE 1 END AS BIT) AS PASSWORD_MIGRATION_PENDING
    FROM dbo.NHANVIEN
    ORDER BY MANV;
END
GO

-- Registers the signed-in employee's own encryption public key. The application signs
-- (employee, version, key digest) before calling; optimistic concurrency on PUBKEY_VERSION.
CREATE OR ALTER PROCEDURE dbo.USP_EMP_SET_PUBKEY
    @ACTOR            VARCHAR(20),
    @PUBKEY           VARCHAR(MAX),
    @EXPECTED_VERSION INT,
    @NEW_VERSION      INT,
    @KID              VARCHAR(64),
    @SIG              VARBINARY(128),
    @REQUEST_ID       VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF @PUBKEY IS NULL OR LEN(@PUBKEY) < 100 OR @KID IS NULL OR @SIG IS NULL
        THROW 50400, N'Public key registration is incomplete.', 1;
    IF @NEW_VERSION IS NULL OR @EXPECTED_VERSION IS NULL OR @NEW_VERSION <= @EXPECTED_VERSION
        THROW 50400, N'Record version is invalid.', 1;
    IF EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE PUBKEY = @PUBKEY AND MANV <> @ACTOR)
        THROW 50409, N'This public key is already registered.', 1;

    UPDATE dbo.NHANVIEN
    SET PUBKEY = @PUBKEY, PUBKEY_VERSION = @NEW_VERSION, PUBKEY_KID = @KID, PUBKEY_SIG = @SIG
    WHERE MANV = @ACTOR AND IS_ACTIVE = 1 AND PUBKEY_VERSION = @EXPECTED_VERSION;
    IF @@ROWCOUNT <> 1
        THROW 50409, N'The public key was changed concurrently. Reload and try again.', 1;

    DECLARE @DETAIL NVARCHAR(400) = CONCAT(N'version=', @NEW_VERSION, N';key_sha256=',
        CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', CAST(@PUBKEY AS VARBINARY(MAX))), 2));
    EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.PUBKEY_REGISTER', 'EMPLOYEE', @ACTOR, 'SUCCESS', @REQUEST_ID, @DETAIL;
END
GO

-- Administrator stores a salary that was encrypted in the administrator's browser to the target
-- employee's registered public key. The application signs (employee, version, ciphertext digest).
CREATE OR ALTER PROCEDURE dbo.USP_EMP_SET_SALARY
    @ACTOR            VARCHAR(20),
    @MANV             VARCHAR(20),
    @LUONG            VARBINARY(MAX),
    @EXPECTED_VERSION INT,
    @NEW_VERSION      INT,
    @KID              VARCHAR(64),
    @SIG              VARBINARY(128),
    @REQUEST_ID       VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND VAITRO = 'ADMIN' AND IS_ACTIVE = 1)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.SALARY_SET', 'EMPLOYEE', @MANV, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have permission to manage employees.', 1;
    END
    IF @LUONG IS NULL OR DATALENGTH(@LUONG) = 0 OR @KID IS NULL OR @SIG IS NULL
        THROW 50400, N'Encrypted salary is required.', 1;
    IF @NEW_VERSION IS NULL OR @EXPECTED_VERSION IS NULL OR @NEW_VERSION <= @EXPECTED_VERSION
        THROW 50400, N'Record version is invalid.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @MANV)
        THROW 50404, N'Employee does not exist.', 1;
    IF EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @MANV AND PUBKEY IS NULL)
        THROW 50409, N'The employee has not registered an encryption key yet.', 1;

    UPDATE dbo.NHANVIEN
    SET LUONG = @LUONG, LUONG_VERSION = @NEW_VERSION, LUONG_KID = @KID, LUONG_SIG = @SIG, LUONG_SET_BY = @ACTOR
    WHERE MANV = @MANV AND LUONG_VERSION = @EXPECTED_VERSION;
    IF @@ROWCOUNT <> 1
        THROW 50409, N'The salary was changed concurrently. Reload and try again.', 1;

    DECLARE @DETAIL NVARCHAR(400) = CONCAT(N'version=', @NEW_VERSION, N';ct_sha256=',
        CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', @LUONG), 2));
    EXEC dbo.USP__AUDIT @ACTOR, 'EMPLOYEE.SALARY_SET', 'EMPLOYEE', @MANV, 'SUCCESS', @REQUEST_ID, @DETAIL;
END
GO

-- ---------- classes ----------
CREATE OR ALTER PROCEDURE dbo.USP_CLASS_LIST
    @ACTOR VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT l.MALOP, l.TENLOP, l.MANV, COUNT(sv.MASV) AS SO_SINH_VIEN
    FROM dbo.LOP l
    LEFT JOIN dbo.SINHVIEN sv ON sv.MALOP = l.MALOP
    WHERE l.MANV = @ACTOR
    GROUP BY l.MALOP, l.TENLOP, l.MANV
    ORDER BY l.MALOP;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_CLASS_CREATE
    @ACTOR      VARCHAR(20),
    @MALOP      VARCHAR(20),
    @TENLOP     NVARCHAR(100),
    @REQUEST_ID VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND IS_ACTIVE = 1)
        THROW 50403, N'You do not have permission to create classes.', 1;
    IF EXISTS (SELECT 1 FROM dbo.LOP WHERE MALOP = @MALOP)
        THROW 50409, N'Class ID already exists. Please choose a different ID.', 1;
    INSERT INTO dbo.LOP (MALOP, TENLOP, MANV) VALUES (@MALOP, @TENLOP, @ACTOR);
    EXEC dbo.USP__AUDIT @ACTOR, 'CLASS.CREATE', 'CLASS', @MALOP, 'SUCCESS', @REQUEST_ID, NULL;
END
GO

-- A class that does not exist and a class owned by someone else produce the same response.
CREATE OR ALTER PROCEDURE dbo.USP_CLASS_UPDATE
    @ACTOR      VARCHAR(20),
    @MALOP      VARCHAR(20),
    @TENLOP     NVARCHAR(100),
    @REQUEST_ID VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.LOP SET TENLOP = @TENLOP WHERE MALOP = @MALOP AND MANV = @ACTOR;
    IF @@ROWCOUNT <> 1
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'CLASS.UPDATE', 'CLASS', @MALOP, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this class.', 1;
    END
    EXEC dbo.USP__AUDIT @ACTOR, 'CLASS.UPDATE', 'CLASS', @MALOP, 'SUCCESS', @REQUEST_ID, NULL;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_CLASS_DELETE
    @ACTOR      VARCHAR(20),
    @MALOP      VARCHAR(20),
    @REQUEST_ID VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.LOP WHERE MALOP = @MALOP AND MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'CLASS.DELETE', 'CLASS', @MALOP, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this class.', 1;
    END
    IF EXISTS (SELECT 1 FROM dbo.SINHVIEN WHERE MALOP = @MALOP)
        THROW 50409, N'Cannot delete this class because it still has students. Please remove the students first.', 1;
    DELETE FROM dbo.LOP WHERE MALOP = @MALOP AND MANV = @ACTOR;
    EXEC dbo.USP__AUDIT @ACTOR, 'CLASS.DELETE', 'CLASS', @MALOP, 'SUCCESS', @REQUEST_ID, NULL;
END
GO

-- ---------- students ----------
CREATE OR ALTER PROCEDURE dbo.USP_STUDENT_LIST
    @ACTOR VARCHAR(20),
    @MALOP VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.LOP WHERE MALOP = @MALOP AND MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.LIST', 'CLASS', @MALOP, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have access to this class.', 1;
    END
    SELECT MASV, HOTEN, CONVERT(NVARCHAR(10), NGAYSINH, 23) AS NGAYSINH, DIACHI, MALOP, TENDN
    FROM dbo.SINHVIEN
    WHERE MALOP = @MALOP
    ORDER BY MASV;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_STUDENT_CREATE
    @ACTOR         VARCHAR(20),
    @MASV          NVARCHAR(20),
    @HOTEN         NVARCHAR(100),
    @NGAYSINH      DATE,
    @DIACHI        NVARCHAR(200),
    @MALOP         VARCHAR(20),
    @TENDN         NVARCHAR(50),
    @PASSWORD_HASH VARCHAR(255),
    @REQUEST_ID    VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.LOP WHERE MALOP = @MALOP AND MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.CREATE', 'STUDENT', @MASV, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this class.', 1;
    END
    IF @PASSWORD_HASH IS NOT NULL AND LEFT(@PASSWORD_HASH, 10) <> '$argon2id$'
        THROW 50400, N'Password hash format is invalid.', 1;
    IF EXISTS (SELECT 1 FROM dbo.SINHVIEN WHERE MASV = @MASV)
        THROW 50409, N'Student ID already exists.', 1;
    IF EXISTS (SELECT 1 FROM dbo.SINHVIEN WHERE TENDN = @TENDN)
        THROW 50409, N'Username already exists.', 1;
    INSERT INTO dbo.SINHVIEN (MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, PASSWORD_HASH)
    VALUES (@MASV, @HOTEN, @NGAYSINH, @DIACHI, @MALOP, @TENDN, @PASSWORD_HASH);
    EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.CREATE', 'STUDENT', @MASV, 'SUCCESS', @REQUEST_ID, NULL;
END
GO

-- @PASSWORD_HASH NULL keeps the current password.
CREATE OR ALTER PROCEDURE dbo.USP_STUDENT_UPDATE
    @ACTOR         VARCHAR(20),
    @MASV          NVARCHAR(20),
    @MALOP         VARCHAR(20),
    @HOTEN         NVARCHAR(100),
    @NGAYSINH      DATE,
    @DIACHI        NVARCHAR(200),
    @TENDN         NVARCHAR(50),
    @PASSWORD_HASH VARCHAR(255),
    @REQUEST_ID    VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (
        SELECT 1 FROM dbo.SINHVIEN sv JOIN dbo.LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV AND sv.MALOP = @MALOP AND l.MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.UPDATE', 'STUDENT', @MASV, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this student.', 1;
    END
    IF @PASSWORD_HASH IS NOT NULL AND LEFT(@PASSWORD_HASH, 10) <> '$argon2id$'
        THROW 50400, N'Password hash format is invalid.', 1;
    IF EXISTS (SELECT 1 FROM dbo.SINHVIEN WHERE TENDN = @TENDN AND MASV <> @MASV)
        THROW 50409, N'The username is already being used by another student.', 1;
    UPDATE dbo.SINHVIEN
    SET HOTEN = @HOTEN, NGAYSINH = @NGAYSINH, DIACHI = @DIACHI, TENDN = @TENDN,
        PASSWORD_HASH = COALESCE(@PASSWORD_HASH, PASSWORD_HASH)
    WHERE MASV = @MASV AND MALOP = @MALOP;
    DECLARE @DETAIL NVARCHAR(400) = CASE WHEN @PASSWORD_HASH IS NULL THEN NULL ELSE N'password changed' END;
    EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.UPDATE', 'STUDENT', @MASV, 'SUCCESS', @REQUEST_ID, @DETAIL;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_STUDENT_DELETE
    @ACTOR      VARCHAR(20),
    @MALOP      VARCHAR(20),
    @MASV       NVARCHAR(20),
    @REQUEST_ID VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF NOT EXISTS (
        SELECT 1 FROM dbo.SINHVIEN sv JOIN dbo.LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV AND sv.MALOP = @MALOP AND l.MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.DELETE', 'STUDENT', @MASV, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this student.', 1;
    END
    DECLARE @GRADES INT;
    BEGIN TRANSACTION;
        DELETE FROM dbo.BANGDIEM WHERE MASV = @MASV;
        SET @GRADES = @@ROWCOUNT;
        DELETE FROM dbo.SINHVIEN WHERE MASV = @MASV;
        DECLARE @DETAIL NVARCHAR(400) = CONCAT(N'grades_removed=', @GRADES);
        EXEC dbo.USP__AUDIT @ACTOR, 'STUDENT.DELETE', 'STUDENT', @MASV, 'SUCCESS', @REQUEST_ID, @DETAIL;
    COMMIT TRANSACTION;
END
GO

-- ---------- courses ----------
CREATE OR ALTER PROCEDURE dbo.USP_COURSE_LIST
AS
BEGIN
    SET NOCOUNT ON;
    SELECT MAHP, TENHP, SOTC FROM dbo.HOCPHAN ORDER BY MAHP;
END
GO

-- ---------- grades ----------
CREATE OR ALTER PROCEDURE dbo.USP_GRADE_LIST
    @ACTOR VARCHAR(20),
    @MASV  NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (
        SELECT 1 FROM dbo.SINHVIEN sv JOIN dbo.LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV AND l.MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'GRADE.LIST', 'STUDENT', @MASV, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have access to this student.', 1;
    END
    SELECT bd.MASV, bd.MAHP, hp.TENHP, bd.DIEMTHI, bd.VERSION, bd.SIG_KID, bd.SIG, bd.UPDATED_BY, bd.UPDATED_AT
    FROM dbo.BANGDIEM bd
    JOIN dbo.HOCPHAN hp ON hp.MAHP = bd.MAHP
    WHERE bd.MASV = @MASV
    ORDER BY bd.MAHP;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_GRADE_GET_VERSION
    @ACTOR VARCHAR(20),
    @MASV  NVARCHAR(20),
    @MAHP  VARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (
        SELECT 1 FROM dbo.SINHVIEN sv JOIN dbo.LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV AND l.MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'GRADE.UPSERT', 'GRADE', @MASV, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have access to this student.', 1;
    END
    IF NOT EXISTS (SELECT 1 FROM dbo.HOCPHAN WHERE MAHP = @MAHP)
        THROW 50404, N'Course does not exist.', 1;
    SELECT COALESCE((SELECT VERSION FROM dbo.BANGDIEM WHERE MASV = @MASV AND MAHP = @MAHP), 0) AS CURRENT_VERSION;
END
GO

-- Stores a client-encrypted grade together with the application's signature over
-- (student, course, version, signer, ciphertext digest). Optimistic concurrency on VERSION.
CREATE OR ALTER PROCEDURE dbo.USP_GRADE_UPSERT
    @ACTOR            VARCHAR(20),
    @MASV             NVARCHAR(20),
    @MAHP             VARCHAR(20),
    @DIEMTHI          VARBINARY(MAX),
    @EXPECTED_VERSION INT,
    @NEW_VERSION      INT,
    @SIG_KID          VARCHAR(64),
    @SIG              VARBINARY(128),
    @REQUEST_ID       VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    DECLARE @TARGET NVARCHAR(100) = CONCAT(@MASV, N'/', @MAHP);
    IF NOT EXISTS (
        SELECT 1 FROM dbo.SINHVIEN sv JOIN dbo.LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV AND l.MANV = @ACTOR)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'GRADE.UPSERT', 'GRADE', @TARGET, 'DENIED', @REQUEST_ID, NULL;
        THROW 50403, N'You do not have access to this student.', 1;
    END
    IF @DIEMTHI IS NULL OR DATALENGTH(@DIEMTHI) = 0 OR @SIG_KID IS NULL OR @SIG IS NULL
        THROW 50400, N'Encrypted exam score is required.', 1;
    IF @NEW_VERSION IS NULL OR @EXPECTED_VERSION IS NULL OR @NEW_VERSION <= @EXPECTED_VERSION
        THROW 50400, N'Record version is invalid.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.HOCPHAN WHERE MAHP = @MAHP)
        THROW 50404, N'Course does not exist.', 1;

    BEGIN TRANSACTION;
    IF @EXPECTED_VERSION = 0
    BEGIN
        IF EXISTS (SELECT 1 FROM dbo.BANGDIEM WITH (UPDLOCK, HOLDLOCK) WHERE MASV = @MASV AND MAHP = @MAHP)
        BEGIN
            ROLLBACK TRANSACTION;
            THROW 50409, N'The grade was changed concurrently. Reload and try again.', 1;
        END
        INSERT INTO dbo.BANGDIEM (MASV, MAHP, DIEMTHI, VERSION, SIG_KID, SIG, UPDATED_BY, UPDATED_AT)
        VALUES (@MASV, @MAHP, @DIEMTHI, @NEW_VERSION, @SIG_KID, @SIG, @ACTOR, SYSUTCDATETIME());
    END
    ELSE
    BEGIN
        UPDATE dbo.BANGDIEM
        SET DIEMTHI = @DIEMTHI, VERSION = @NEW_VERSION, SIG_KID = @SIG_KID, SIG = @SIG,
            UPDATED_BY = @ACTOR, UPDATED_AT = SYSUTCDATETIME()
        WHERE MASV = @MASV AND MAHP = @MAHP AND VERSION = @EXPECTED_VERSION;
        IF @@ROWCOUNT <> 1
        BEGIN
            ROLLBACK TRANSACTION;
            THROW 50409, N'The grade was changed concurrently. Reload and try again.', 1;
        END
    END
    DECLARE @DETAIL NVARCHAR(400) = CONCAT(N'version=', @NEW_VERSION, N';ct_sha256=',
        CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', @DIEMTHI), 2));
    EXEC dbo.USP__AUDIT @ACTOR, 'GRADE.UPSERT', 'GRADE', @TARGET, 'SUCCESS', @REQUEST_ID, @DETAIL;
    COMMIT TRANSACTION;
END
GO

-- ---------- audit ----------
-- Application-level events only (authentication, integrity verification). Data-change events are
-- written by the procedure that performs the change and cannot be asserted through this procedure.
CREATE OR ALTER PROCEDURE dbo.USP_AUDIT_WRITE
    @ACTOR       VARCHAR(20),
    @ACTION      VARCHAR(64),
    @TARGET_TYPE VARCHAR(32),
    @TARGET_ID   NVARCHAR(100),
    @OUTCOME     VARCHAR(16),
    @REQUEST_ID  VARCHAR(64),
    @DETAIL      NVARCHAR(400)
AS
BEGIN
    SET NOCOUNT ON;
    IF @ACTION NOT LIKE 'AUTH.%' AND @ACTION NOT LIKE 'INTEGRITY.%'
        THROW 50400, N'Audit action is not allowed for application-asserted events.', 1;
    EXEC dbo.USP__AUDIT @ACTOR, @ACTION, @TARGET_TYPE, @TARGET_ID, @OUTCOME, @REQUEST_ID, @DETAIL;
END
GO

CREATE OR ALTER PROCEDURE dbo.USP_AUDIT_LIST
    @ACTOR VARCHAR(20),
    @TOP   INT
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.NHANVIEN WHERE MANV = @ACTOR AND VAITRO = 'ADMIN' AND IS_ACTIVE = 1)
    BEGIN
        EXEC dbo.USP__AUDIT @ACTOR, 'AUDIT.LIST', 'AUDIT', NULL, 'DENIED', NULL, NULL;
        THROW 50403, N'You do not have permission to read the audit log.', 1;
    END
    SELECT TOP (CASE WHEN @TOP BETWEEN 1 AND 500 THEN @TOP ELSE 100 END)
           ID, EVENT_TIME, ACTOR_MANV, ACTION, TARGET_TYPE, TARGET_ID, OUTCOME, REQUEST_ID, DETAIL
    FROM dbo.AUDIT_LOG
    ORDER BY ID DESC;
END
GO

PRINT N'Hardened procedures ready.';
GO
