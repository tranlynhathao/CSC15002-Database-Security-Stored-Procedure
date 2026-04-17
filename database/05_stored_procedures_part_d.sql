-- ============================================================
-- 05_stored_procedures_part_d.sql
-- CSC15002 - Database Security Lab 03
-- Stored procedures for the Lab 03 question (d) web application flow.
--
-- The official NHANVIEN crypto procedures are created in script 04:
-- - SP_INS_PUBLIC_NHANVIEN
-- - SP_SEL_PUBLIC_NHANVIEN
-- ============================================================

USE QLSVNhom;
GO

DROP PROCEDURE IF EXISTS SP_LOGIN;
DROP PROCEDURE IF EXISTS SP_GET_CURRENT_EMPLOYEE;
DROP PROCEDURE IF EXISTS SP_DECRYPT_GRADE;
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
    @MANV_QL NVARCHAR(20),
    @MK      NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF @MK IS NULL OR LTRIM(RTRIM(@MK)) = N''
    BEGIN
        RAISERROR(N'The employee password is required to decrypt grades.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM NHANVIEN
        WHERE MANV = @MANV_QL
          AND MATKHAU = HASHBYTES('SHA1', @MK)
    )
    BEGIN
        RAISERROR(N'The current employee session is no longer valid for grade decryption.', 16, 1);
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
        RAISERROR(N'You do not have permission to view grades for this student.', 16, 1);
        RETURN;
    END

    DECLARE @KeyName NVARCHAR(20);

    SELECT @KeyName = PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV_QL;

    IF @KeyName IS NULL OR LTRIM(RTRIM(@KeyName)) = N''
    BEGIN
        RAISERROR(N'The employee does not have a configured public key.', 16, 1);
        RETURN;
    END

    IF @KeyName <> @MANV_QL
    BEGIN
        RAISERROR(N'Lab 03 requires PUBKEY to be equal to MANV.', 16, 1);
        RETURN;
    END

    SELECT
        bd.MASV,
        bd.MAHP,
        hp.TENHP,
        TRY_CONVERT(
            DECIMAL(4,2),
            CONVERT(
                VARCHAR(10),
                DECRYPTBYASYMKEY(ASYMKEY_ID(@KeyName), bd.DIEMTHI, @MK)
            )
        ) AS DIEMTHI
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

    DECLARE @KeyName NVARCHAR(20);
    DECLARE @KeyId INT;
    DECLARE @PlainBytes VARBINARY(50);
    DECLARE @Encrypted VARBINARY(256);

    SELECT @KeyName = PUBKEY
    FROM NHANVIEN
    WHERE MANV = @MANV_QL;

    IF @KeyName IS NULL OR LTRIM(RTRIM(@KeyName)) = N''
    BEGIN
        RAISERROR(N'The employee does not have a configured public key.', 16, 1);
        RETURN;
    END

    IF @KeyName <> @MANV_QL
    BEGIN
        RAISERROR(N'Lab 03 requires PUBKEY to be equal to MANV.', 16, 1);
        RETURN;
    END

    SET @KeyId = ASYMKEY_ID(@KeyName);

    IF @KeyId IS NULL
    BEGIN
        RAISERROR(N'The public key for the current employee was not found.', 16, 1);
        RETURN;
    END

    SET @PlainBytes = CONVERT(VARBINARY(50), CAST(@DIEMTHI AS VARCHAR(10)));
    SET @Encrypted = ENCRYPTBYASYMKEY(@KeyId, @PlainBytes);

    IF @Encrypted IS NULL
    BEGIN
        RAISERROR(N'Grade encryption failed.', 16, 1);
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

PRINT N'Lab 03 question (d) procedures created successfully.';
PRINT N'Official app flow uses SP_SEL_PUBLIC_NHANVIEN for login and SP_UPSERT_GRADE for server-side RSA grade encryption.';
GO
