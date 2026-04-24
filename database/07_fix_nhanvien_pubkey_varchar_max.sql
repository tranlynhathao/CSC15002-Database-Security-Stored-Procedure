-- ============================================================
-- 07_fix_nhanvien_pubkey_varchar_max.sql
-- Targeted migration for existing Lab 4 databases that still use a short
-- NHANVIEN.PUBKEY column such as VARCHAR(500).
--
-- This script is safe for existing data and does not touch private keys.
-- It only expands the public-key column so browser-generated RSA PEM values
-- can be stored without truncation.
-- ============================================================

USE QLSVNhom;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

BEGIN TRY
    DECLARE @PubkeyConstraintName SYSNAME;
    DECLARE @PubkeyUniqueIndexName SYSNAME;
    DECLARE @PubkeyCheckConstraintName SYSNAME;
    DECLARE @Sql NVARCHAR(MAX);

    SELECT TOP (1) @PubkeyConstraintName = kc.name
    FROM sys.key_constraints kc
    JOIN sys.index_columns ic
      ON ic.object_id = kc.parent_object_id
     AND ic.index_id = kc.unique_index_id
    JOIN sys.columns c
      ON c.object_id = ic.object_id
     AND c.column_id = ic.column_id
    WHERE kc.parent_object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND c.name = N'PUBKEY';

    IF @PubkeyConstraintName IS NOT NULL
    BEGIN
        SET @Sql = N'ALTER TABLE dbo.NHANVIEN DROP CONSTRAINT [' + REPLACE(@PubkeyConstraintName, N']', N']]') + N']';
        EXEC(@Sql);
    END

    SELECT TOP (1) @PubkeyCheckConstraintName = cc.name
    FROM sys.check_constraints cc
    WHERE cc.parent_object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND cc.definition LIKE N'%PUBKEY%';

    IF @PubkeyCheckConstraintName IS NOT NULL
    BEGIN
        SET @Sql = N'ALTER TABLE dbo.NHANVIEN DROP CONSTRAINT [' + REPLACE(@PubkeyCheckConstraintName, N']', N']]') + N']';
        EXEC(@Sql);
    END

    SELECT TOP (1) @PubkeyUniqueIndexName = i.name
    FROM sys.indexes i
    JOIN sys.index_columns ic
      ON ic.object_id = i.object_id
     AND ic.index_id = i.index_id
    JOIN sys.columns c
      ON c.object_id = ic.object_id
     AND c.column_id = ic.column_id
    WHERE i.object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND i.is_unique = 1
      AND i.is_primary_key = 0
      AND i.is_unique_constraint = 0
      AND c.name = N'PUBKEY';

    IF @PubkeyUniqueIndexName IS NOT NULL
    BEGIN
        SET @Sql = N'DROP INDEX [' + REPLACE(@PubkeyUniqueIndexName, N']', N']]') + N'] ON dbo.NHANVIEN';
        EXEC(@Sql);
    END

    ALTER TABLE dbo.NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NULL;

    IF NOT EXISTS (
        SELECT 1
        FROM dbo.NHANVIEN
        WHERE PUBKEY IS NULL OR LTRIM(RTRIM(PUBKEY)) = ''
    )
    BEGIN
        ALTER TABLE dbo.NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NOT NULL;
        PRINT N'NHANVIEN.PUBKEY migrated to VARCHAR(MAX) NOT NULL.';
    END
    ELSE
    BEGIN
        PRINT N'NHANVIEN.PUBKEY migrated to VARCHAR(MAX), but NOT NULL was skipped because some rows still have blank public keys.';
    END
    PRINT N'Note: SQL Server cannot keep a UNIQUE index directly on VARCHAR(MAX).';
    PRINT N'Duplicate public-key checks remain enforced in SP_INS_PUBLIC_ENCRYPT_NHANVIEN.';
END TRY
BEGIN CATCH
    THROW;
END CATCH;
GO
