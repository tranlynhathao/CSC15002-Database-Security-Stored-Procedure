-- ============================================================
-- 09_lab4_public_key_repair_flow.sql
-- Repair helpers for existing Lab 4 databases after the PUBKEY
-- VARCHAR(MAX) migration has been applied.
--
-- This script:
-- - finalizes NHANVIEN.PUBKEY as VARCHAR(MAX) NOT NULL when safe
-- - recreates the public-key update procedure used by the browser repair flow
-- - prints a diagnostic query so you can spot truncated or fake keys
-- ============================================================

USE QLSVNhom;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

BEGIN TRY
    ALTER TABLE dbo.NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NULL;

    IF NOT EXISTS (
        SELECT 1
        FROM dbo.NHANVIEN
        WHERE PUBKEY IS NULL OR LTRIM(RTRIM(PUBKEY)) = ''
    )
    BEGIN
        ALTER TABLE dbo.NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NOT NULL;
        PRINT N'NHANVIEN.PUBKEY is now VARCHAR(MAX) NOT NULL.';
    END
    ELSE
    BEGIN
        PRINT N'NHANVIEN.PUBKEY is VARCHAR(MAX), but NOT NULL was skipped because some rows still have blank public keys.';
    END
END TRY
BEGIN CATCH
    THROW;
END CATCH;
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

SELECT
    MANV,
    TENDN,
    LEN(PUBKEY) AS PubKeyLength,
    LEFT(PUBKEY, 50) AS StartsWith,
    RIGHT(PUBKEY, 50) AS EndsWith
FROM NHANVIEN
ORDER BY MANV;
GO
