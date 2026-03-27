-- ============================================================
-- 05_stored_procedures_part_d.sql
-- Stored procedures for the Spring Boot web application of Lab 3 question (d)
-- Run this script on QLSVNhom after the schema exists.
-- If the app fails with "Could not find stored procedure 'SP_LOGIN'",
-- this script has not been executed on the target database yet.
-- Grade encryption uses SQL Server asymmetric keys. On the target SQL Server
-- 2022 instance, the seed script creates RSA_2048 keys because RSA_512 is not
-- accepted by CREATE ASYMMETRIC KEY on that server.
-- ============================================================

USE QLSVNhom;
GO

CREATE OR ALTER PROCEDURE SP_LOGIN
    @MANV    NVARCHAR(20),
    @MATKHAU NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee ID does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM NHANVIEN
        WHERE MANV = @MANV
          AND MATKHAU = HASHBYTES('SHA1', @MATKHAU)
    )
    BEGIN
        RAISERROR(N'Password is incorrect.', 16, 1);
        RETURN;
    END

    SELECT
        MANV,
        HOTEN,
        EMAIL,
        TRY_CAST(CONVERT(VARCHAR(50), LUONG) AS DECIMAL(18,2)) AS LUONG,
        TENDN,
        PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_GET_CURRENT_EMPLOYEE
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee does not exist.', 16, 1);
        RETURN;
    END

    SELECT
        MANV,
        HOTEN,
        EMAIL,
        TRY_CAST(CONVERT(VARCHAR(50), LUONG) AS DECIMAL(18,2)) AS LUONG,
        TENDN,
        PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_GET_CLASSES_BY_MANV
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT
        l.MALOP,
        l.TENLOP,
        l.MANV,
        COUNT(sv.MASV) AS SO_SINH_VIEN
    FROM LOP l
    LEFT JOIN SINHVIEN sv ON sv.MALOP = l.MALOP
    WHERE l.MANV = @MANV
    GROUP BY l.MALOP, l.TENLOP, l.MANV
    ORDER BY l.MALOP;
END
GO

CREATE OR ALTER PROCEDURE SP_INSERT_CLASS
    @MALOP  NVARCHAR(20),
    @TENLOP NVARCHAR(100),
    @MANV   NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee does not exist.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Class ID already exists. Please choose a different ID.', 16, 1);
        RETURN;
    END

    INSERT INTO LOP (MALOP, TENLOP, MANV)
    VALUES (@MALOP, @TENLOP, @MANV);
END
GO

CREATE OR ALTER PROCEDURE SP_UPDATE_CLASS
    @MALOP  NVARCHAR(20),
    @TENLOP NVARCHAR(100),
    @MANV   NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Class does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV)
    BEGIN
        RAISERROR(N'You do not have permission to update this class.', 16, 1);
        RETURN;
    END

    UPDATE LOP
    SET TENLOP = @TENLOP
    WHERE MALOP = @MALOP AND MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_DELETE_CLASS
    @MALOP NVARCHAR(20),
    @MANV  NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Class does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV)
    BEGIN
        RAISERROR(N'You do not have permission to delete this class.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM SINHVIEN WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Cannot delete this class because it still has students. Please remove the students first.', 16, 1);
        RETURN;
    END

    DELETE FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_GET_STUDENTS_BY_MALOP
    @MALOP NVARCHAR(20),
    @MANV  NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV)
    BEGIN
        RAISERROR(N'You do not have permission to view students in this class.', 16, 1);
        RETURN;
    END

    SELECT
        sv.MASV,
        sv.HOTEN,
        CONVERT(NVARCHAR(10), sv.NGAYSINH, 23) AS NGAYSINH,
        sv.DIACHI,
        sv.MALOP,
        sv.TENDN
    FROM SINHVIEN sv
    WHERE sv.MALOP = @MALOP
    ORDER BY sv.MASV;
END
GO

CREATE OR ALTER PROCEDURE SP_INSERT_STUDENT
    @MASV     NVARCHAR(20),
    @HOTEN    NVARCHAR(100),
    @NGAYSINH DATE,
    @DIACHI   NVARCHAR(200),
    @MALOP    NVARCHAR(20),
    @TENDN    NVARCHAR(50),
    @MATKHAU  NVARCHAR(100),
    @MANV_QL  NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV_QL)
    BEGIN
        RAISERROR(N'You do not have permission to add students to this class.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM SINHVIEN WHERE MASV = @MASV)
    BEGIN
        RAISERROR(N'Student ID already exists.', 16, 1);
        RETURN;
    END

    IF @TENDN IS NOT NULL AND EXISTS (SELECT 1 FROM SINHVIEN WHERE TENDN = @TENDN)
    BEGIN
        RAISERROR(N'Username already exists.', 16, 1);
        RETURN;
    END

    INSERT INTO SINHVIEN (MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, MATKHAU)
    VALUES (
        @MASV,
        @HOTEN,
        @NGAYSINH,
        @DIACHI,
        @MALOP,
        @TENDN,
        HASHBYTES('SHA1', @MATKHAU)
    );
END
GO

CREATE OR ALTER PROCEDURE SP_UPDATE_STUDENT
    @MASV     NVARCHAR(20),
    @HOTEN    NVARCHAR(100),
    @NGAYSINH DATE,
    @DIACHI   NVARCHAR(200),
    @MALOP    NVARCHAR(20),
    @TENDN    NVARCHAR(50),
    @MATKHAU  NVARCHAR(100),
    @MANV_QL  NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Class does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV_QL)
    BEGIN
        RAISERROR(N'You do not have permission to update students in this class.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM SINHVIEN WHERE MASV = @MASV)
    BEGIN
        RAISERROR(N'Student does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM SINHVIEN WHERE MASV = @MASV AND MALOP = @MALOP)
    BEGIN
        RAISERROR(N'The student does not belong to the selected class.', 16, 1);
        RETURN;
    END

    IF @TENDN IS NOT NULL AND EXISTS (
        SELECT 1 FROM SINHVIEN WHERE TENDN = @TENDN AND MASV <> @MASV
    )
    BEGIN
        RAISERROR(N'The username is already being used by another student.', 16, 1);
        RETURN;
    END

    UPDATE SINHVIEN
    SET HOTEN = @HOTEN,
        NGAYSINH = @NGAYSINH,
        DIACHI = @DIACHI,
        TENDN = @TENDN,
        MATKHAU = CASE
                      WHEN @MATKHAU IS NOT NULL AND LEN(@MATKHAU) > 0
                      THEN HASHBYTES('SHA1', @MATKHAU)
                      ELSE MATKHAU
                  END
    WHERE MASV = @MASV
      AND MALOP = @MALOP;
END
GO

CREATE OR ALTER PROCEDURE SP_DELETE_STUDENT
    @MALOP   NVARCHAR(20),
    @MASV    NVARCHAR(20),
    @MANV_QL NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP)
    BEGIN
        RAISERROR(N'Class does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM LOP WHERE MALOP = @MALOP AND MANV = @MANV_QL)
    BEGIN
        RAISERROR(N'You do not have permission to delete students in this class.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM SINHVIEN WHERE MASV = @MASV)
    BEGIN
        RAISERROR(N'Student does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM SINHVIEN WHERE MASV = @MASV AND MALOP = @MALOP)
    BEGIN
        RAISERROR(N'The student does not belong to the selected class.', 16, 1);
        RETURN;
    END

    BEGIN TRANSACTION;
    BEGIN TRY
        DELETE FROM BANGDIEM WHERE MASV = @MASV;
        DELETE FROM SINHVIEN WHERE MASV = @MASV;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
END
GO

CREATE OR ALTER PROCEDURE SP_GET_ALL_COURSES
AS
BEGIN
    SET NOCOUNT ON;

    SELECT MAHP, TENHP, SOTC
    FROM HOCPHAN
    ORDER BY MAHP;
END
GO

CREATE OR ALTER PROCEDURE SP_GET_GRADES_BY_MASV
    @MASV    NVARCHAR(20),
    @MANV_QL NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV_QL
    )
    BEGIN
        RAISERROR(N'You do not have permission to view grades for this student.', 16, 1);
        RETURN;
    END

    SELECT
        bd.MASV,
        bd.MAHP,
        hp.TENHP,
        N'Encrypted [SQL Server RSA]' AS DIEM_DISPLAY
    FROM BANGDIEM bd
    JOIN HOCPHAN hp ON hp.MAHP = bd.MAHP
    WHERE bd.MASV = @MASV
    ORDER BY bd.MAHP;
END
GO

CREATE OR ALTER PROCEDURE SP_UPSERT_GRADE
    @MASV    NVARCHAR(20),
    @MAHP    NVARCHAR(20),
    @DIEMTHI DECIMAL(4,2),
    @MANV_QL NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF @DIEMTHI < 0 OR @DIEMTHI > 10
    BEGIN
        RAISERROR(N'Exam score must be between 0.00 and 10.00.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV_QL
    )
    BEGIN
        RAISERROR(N'You do not have permission to enter grades for this student.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM HOCPHAN WHERE MAHP = @MAHP)
    BEGIN
        RAISERROR(N'Course does not exist.', 16, 1);
        RETURN;
    END

    DECLARE @KeyName NVARCHAR(128);
    DECLARE @KeyId   INT;
    DECLARE @PlainBytes VARBINARY(50);
    DECLARE @Encrypted  VARBINARY(256);

    SELECT @KeyName = PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV_QL;

    IF @KeyName IS NULL OR LTRIM(RTRIM(@KeyName)) = N''
    BEGIN
        RAISERROR(N'The employee does not have a configured public key.', 16, 1);
        RETURN;
    END

    SET @KeyId = AsymKey_ID(@KeyName);

    IF @KeyId IS NULL
    BEGIN
        RAISERROR(N'Public key %s was not found. Please contact the administrator.', 16, 1, @KeyName);
        RETURN;
    END

    SET @PlainBytes = CONVERT(VARBINARY(50), CAST(@DIEMTHI AS VARCHAR(10)));
    SET @Encrypted = ENCRYPTBYASYMKEY(@KeyId, @PlainBytes);

    IF @Encrypted IS NULL
    BEGIN
        RAISERROR(N'Grade encryption failed. Please check the key configuration.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM BANGDIEM WHERE MASV = @MASV AND MAHP = @MAHP)
    BEGIN
        UPDATE BANGDIEM
        SET DIEMTHI = @Encrypted
        WHERE MASV = @MASV
          AND MAHP = @MAHP;
    END
    ELSE
    BEGIN
        INSERT INTO BANGDIEM (MASV, MAHP, DIEMTHI)
        VALUES (@MASV, @MAHP, @Encrypted);
    END
END
GO

CREATE OR ALTER PROCEDURE SP_DECRYPT_GRADE
    @MASV    NVARCHAR(20),
    @MAHP    NVARCHAR(20),
    @MANV_QL NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @KeyName NVARCHAR(128);
    DECLARE @KeyId INT;
    DECLARE @Encrypted VARBINARY(256);
    DECLARE @Decrypted VARBINARY(50);
    DECLARE @KeyPassword NVARCHAR(128) = N'Lab3AsymKey@2026';

    SELECT @KeyName = PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV_QL;

    SET @KeyId = AsymKey_ID(@KeyName);

    SELECT @Encrypted = DIEMTHI
    FROM BANGDIEM
    WHERE MASV = @MASV AND MAHP = @MAHP;

    IF @Encrypted IS NULL
    BEGIN
        SELECT N'No grade available.' AS DIEM_GIAI_MA;
        RETURN;
    END

    SET @Decrypted = DECRYPTBYASYMKEY(@KeyId, @Encrypted, @KeyPassword);

    SELECT
        @MASV AS MASV,
        @MAHP AS MAHP,
        CAST(CONVERT(VARCHAR(10), @Decrypted) AS DECIMAL(4,2)) AS DIEM_GIAI_MA;
END
GO

PRINT N'Question (d) stored procedures created on QLSVNhom.';
PRINT N'Required procedures now available: SP_LOGIN, SP_GET_CURRENT_EMPLOYEE, class CRUD, student CRUD, course listing, grade listing, and SP_UPSERT_GRADE.';
GO
