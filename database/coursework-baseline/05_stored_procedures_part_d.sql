-- ============================================================
-- 05_stored_procedures_part_d.sql
-- Stored procedures for the Spring Boot web application upgraded to Lab 4
--
-- Lab 4 rules applied here:
-- - passwords are already SHA1-hashed on the client before they reach SQL Server
-- - employee salary is already encrypted on the client before insertion
-- - grade ciphertext is already encrypted on the client before insertion
-- - SQL Server stores and returns ciphertext as-is; decryption happens only on the client
-- ============================================================

USE QLSVNhom;
GO

DROP PROCEDURE IF EXISTS SP_LOGIN;
GO

DROP PROCEDURE IF EXISTS SP_GET_CURRENT_EMPLOYEE;
GO

DROP PROCEDURE IF EXISTS SP_UPDATE_NHANVIEN_PUBLIC_KEY;
GO

CREATE OR ALTER PROCEDURE SP_SEL_PUBLIC_ENCRYPT_NHANVIEN
    @TENDN NVARCHAR(100),
    @MK    VARBINARY(MAX)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE TENDN = @TENDN)
    BEGIN
        RAISERROR(N'Username does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM NHANVIEN
        WHERE TENDN = @TENDN
          AND MATKHAU = @MK
    )
    BEGIN
        RAISERROR(N'Password is incorrect.', 16, 1);
        RETURN;
    END

    SELECT MANV, HOTEN, EMAIL, LUONG
    FROM NHANVIEN
    WHERE TENDN = @TENDN;
END
GO

CREATE OR ALTER PROCEDURE SP_SEL_NHANVIEN_BY_MANV
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee does not exist.', 16, 1);
        RETURN;
    END

    SELECT MANV, HOTEN, EMAIL, LUONG, TENDN, PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_SEL_ALL_NHANVIEN
AS
BEGIN
    SET NOCOUNT ON;

    SELECT MANV, HOTEN, EMAIL, LUONG, TENDN, PUBKEY
    FROM NHANVIEN
    ORDER BY MANV;
END
GO

CREATE OR ALTER PROCEDURE SP_INS_PUBLIC_ENCRYPT_NHANVIEN
    @MANV  NVARCHAR(20),
    @HOTEN NVARCHAR(100),
    @EMAIL NVARCHAR(100),
    @LUONG VARBINARY(MAX),
    @TENDN NVARCHAR(100),
    @MK    VARBINARY(MAX),
    @PUB   VARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;

    IF EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee ID already exists.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM NHANVIEN WHERE TENDN = @TENDN)
    BEGIN
        RAISERROR(N'Username already exists.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM NHANVIEN WHERE PUBKEY = @PUB)
    BEGIN
        RAISERROR(N'Public key already exists.', 16, 1);
        RETURN;
    END

    INSERT INTO NHANVIEN (MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)
    VALUES (@MANV, @HOTEN, @EMAIL, @LUONG, @TENDN, @MK, @PUB);
END
GO

CREATE OR ALTER PROCEDURE SP_UPDATE_NHANVIEN_PUBLIC_KEY
    @MANV NVARCHAR(20),
    @PUB  VARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE MANV = @MANV)
    BEGIN
        RAISERROR(N'Employee does not exist.', 16, 1);
        RETURN;
    END

    IF @PUB IS NULL OR LTRIM(RTRIM(@PUB)) = ''
    BEGIN
        RAISERROR(N'Public key is required.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM NHANVIEN WHERE PUBKEY = @PUB AND MANV <> @MANV)
    BEGIN
        RAISERROR(N'Public key already exists for another employee.', 16, 1);
        RETURN;
    END

    UPDATE NHANVIEN
    SET PUBKEY = @PUB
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
    @MATKHAU  VARBINARY(MAX),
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
        @MATKHAU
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
    @MATKHAU  VARBINARY(MAX),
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
                      WHEN @MATKHAU IS NOT NULL AND DATALENGTH(@MATKHAU) > 0
                      THEN @MATKHAU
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
    @MASV NVARCHAR(20),
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV
    )
    BEGIN
        RAISERROR(N'You do not have permission to view grades for this student.', 16, 1);
        RETURN;
    END

    SELECT
        bd.MASV,
        bd.MAHP,
        hp.TENHP,
        bd.DIEMTHI
    FROM BANGDIEM bd
    JOIN HOCPHAN hp ON hp.MAHP = bd.MAHP
    WHERE bd.MASV = @MASV
    ORDER BY bd.MAHP;
END
GO

CREATE OR ALTER PROCEDURE SP_UPSERT_GRADE
    @MASV NVARCHAR(20),
    @MAHP NVARCHAR(20),
    @DIEMTHI VARBINARY(MAX),
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF @DIEMTHI IS NULL OR DATALENGTH(@DIEMTHI) = 0
    BEGIN
        RAISERROR(N'Encrypted exam score is required.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV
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

    IF EXISTS (SELECT 1 FROM BANGDIEM WHERE MASV = @MASV AND MAHP = @MAHP)
    BEGIN
        UPDATE BANGDIEM
        SET DIEMTHI = @DIEMTHI
        WHERE MASV = @MASV
          AND MAHP = @MAHP;
    END
    ELSE
    BEGIN
        INSERT INTO BANGDIEM (MASV, MAHP, DIEMTHI)
        VALUES (@MASV, @MAHP, @DIEMTHI);
    END
END
GO

DROP PROCEDURE IF EXISTS SP_DECRYPT_GRADE;
GO

PRINT N'Lab 4 stored procedures created on QLSVNhom.';
PRINT N'Required procedures now available: SP_INS_PUBLIC_ENCRYPT_NHANVIEN, SP_SEL_PUBLIC_ENCRYPT_NHANVIEN, SP_SEL_NHANVIEN_BY_MANV, SP_SEL_ALL_NHANVIEN, class CRUD, student CRUD, course listing, grade listing, and SP_UPSERT_GRADE.';
GO
