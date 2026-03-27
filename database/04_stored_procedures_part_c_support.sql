-- ============================================================
-- 04_stored_procedures_part_c_support.sql
-- Support procedures for earlier lab parts (a), (b), and (c)
-- These procedures are not used for the question (d) web app login flow.
-- ============================================================

USE QLSVNhom;
GO

CREATE OR ALTER PROCEDURE SP_SINHVIEN_LOGIN
    @TENDN   NVARCHAR(50),
    @MATKHAU NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM SINHVIEN WHERE TENDN = @TENDN)
    BEGIN
        RAISERROR(N'Student username does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1 FROM SINHVIEN
        WHERE TENDN = @TENDN
          AND MATKHAU = HASHBYTES('SHA1', @MATKHAU)
    )
    BEGIN
        RAISERROR(N'Student password is incorrect.', 16, 1);
        RETURN;
    END

    SELECT MASV, HOTEN, TENDN, MALOP
    FROM SINHVIEN
    WHERE TENDN = @TENDN;
END
GO

CREATE OR ALTER PROCEDURE SP_NHANVIEN_LOGIN_BY_TENDN
    @TENDN   NVARCHAR(50),
    @MATKHAU NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (SELECT 1 FROM NHANVIEN WHERE TENDN = @TENDN)
    BEGIN
        RAISERROR(N'Employee username does not exist.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1 FROM NHANVIEN
        WHERE TENDN = @TENDN
          AND MATKHAU = HASHBYTES('SHA1', @MATKHAU)
    )
    BEGIN
        RAISERROR(N'Employee password is incorrect.', 16, 1);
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
    WHERE TENDN = @TENDN;
END
GO

CREATE OR ALTER PROCEDURE SP_DOI_MATKHAU_SINHVIEN
    @MASV        NVARCHAR(20),
    @MATKHAU_CU  NVARCHAR(100),
    @MATKHAU_MOI NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (
        SELECT 1 FROM SINHVIEN
        WHERE MASV = @MASV
          AND MATKHAU = HASHBYTES('SHA1', @MATKHAU_CU)
    )
    BEGIN
        RAISERROR(N'The current password is incorrect.', 16, 1);
        RETURN;
    END

    IF LEN(@MATKHAU_MOI) < 6
    BEGIN
        RAISERROR(N'The new password must be at least 6 characters long.', 16, 1);
        RETURN;
    END

    UPDATE SINHVIEN
    SET MATKHAU = HASHBYTES('SHA1', @MATKHAU_MOI)
    WHERE MASV = @MASV;

    PRINT N'Password changed successfully.';
END
GO

CREATE OR ALTER PROCEDURE SP_XEM_BANG_DIEM_SINHVIEN
    @MASV    NVARCHAR(20),
    @TENDN   NVARCHAR(50),
    @MATKHAU NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (
        SELECT 1 FROM SINHVIEN
        WHERE MASV = @MASV
          AND TENDN = @TENDN
          AND MATKHAU = HASHBYTES('SHA1', @MATKHAU)
    )
    BEGIN
        RAISERROR(N'Student authentication failed.', 16, 1);
        RETURN;
    END

    SELECT
        bd.MASV,
        bd.MAHP,
        hp.TENHP,
        hp.SOTC,
        N'Encrypted [SQL Server RSA]' AS DIEM_DISPLAY
    FROM BANGDIEM bd
    JOIN HOCPHAN hp ON hp.MAHP = bd.MAHP
    WHERE bd.MASV = @MASV
    ORDER BY bd.MAHP;
END
GO

PRINT N'Support stored procedures for part (c) created.';
GO
