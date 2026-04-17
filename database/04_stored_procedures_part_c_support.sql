-- ============================================================
-- 04_stored_procedures_part_c_support.sql
-- CSC15002 - Database Security Lab 03
-- Official NHANVIEN public-key procedures for Lab 03.
--
-- Interpretation choice:
-- - The written Lab 03 intent uses TENDN and MK for SP_SEL_PUBLIC_NHANVIEN.
-- - This official branch follows that written intent.
--
-- Runtime note:
-- - The written Lab 03 handout says RSA_512.
-- - The verified target SQL Server 2022 Express instance rejects RSA_512 in
--   CREATE ASYMMETRIC KEY.
-- - The runnable branch therefore uses RSA_2048 while preserving the same
--   Lab 03 server-side public-key encryption model.
-- ============================================================

USE QLSVNhom;
GO

CREATE OR ALTER PROCEDURE SP_INS_PUBLIC_NHANVIEN
    @MANV    VARCHAR(20),
    @HOTEN   NVARCHAR(100),
    @EMAIL   VARCHAR(100),
    @LUONGCB INT,
    @TENDN   NVARCHAR(100),
    @MK      NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @HASHED_PASSWORD VARBINARY(20);
    DECLARE @ENCRYPTED_LUONG VARBINARY(MAX);
    DECLARE @SQL NVARCHAR(MAX);
    DECLARE @ESCAPED_MK NVARCHAR(300);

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

    IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = @MANV)
    BEGIN
        RAISERROR(N'Asymmetric key for this employee already exists.', 16, 1);
        RETURN;
    END

    SET @HASHED_PASSWORD = HASHBYTES('SHA1', @MK);

    SET @ESCAPED_MK = REPLACE(@MK, N'''', N'''''');
    SET @SQL = N'CREATE ASYMMETRIC KEY ' + QUOTENAME(@MANV) +
               N' WITH ALGORITHM = RSA_2048 ENCRYPTION BY PASSWORD = N''' + @ESCAPED_MK + N''';';
    EXEC (@SQL);

    SET @ENCRYPTED_LUONG = ENCRYPTBYASYMKEY(
        ASYMKEY_ID(@MANV),
        CONVERT(VARBINARY(100), CONVERT(VARCHAR(30), @LUONGCB))
    );

    IF @ENCRYPTED_LUONG IS NULL
    BEGIN
        RAISERROR(N'Salary encryption failed.', 16, 1);
        RETURN;
    END

    INSERT INTO NHANVIEN (MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)
    VALUES (@MANV, @HOTEN, @EMAIL, @ENCRYPTED_LUONG, @TENDN, @HASHED_PASSWORD, @MANV);
END
GO

CREATE OR ALTER PROCEDURE SP_SEL_PUBLIC_NHANVIEN
    @TENDN NVARCHAR(100),
    @MK    NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @HASHED_PASSWORD VARBINARY(20);
    DECLARE @MANV VARCHAR(20);

    SET @HASHED_PASSWORD = HASHBYTES('SHA1', @MK);

    SELECT @MANV = MANV
    FROM NHANVIEN
    WHERE TENDN = @TENDN
      AND MATKHAU = @HASHED_PASSWORD;

    IF @MANV IS NULL
    BEGIN
        RAISERROR(N'Incorrect TENDN or MK.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = @MANV)
    BEGIN
        RAISERROR(N'The employee asymmetric key does not exist.', 16, 1);
        RETURN;
    END

    SELECT
        MANV,
        HOTEN,
        EMAIL,
        CAST(
            CONVERT(
                VARCHAR(30),
                DECRYPTBYASYMKEY(ASYMKEY_ID(@MANV), LUONG, @MK)
            ) AS INT
        ) AS LUONGCB
    FROM NHANVIEN
    WHERE TENDN = @TENDN
      AND MATKHAU = @HASHED_PASSWORD;
END
GO

PRINT N'Official Lab 03 NHANVIEN procedures created: SP_INS_PUBLIC_NHANVIEN, SP_SEL_PUBLIC_NHANVIEN.';
GO
