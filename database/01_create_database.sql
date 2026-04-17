-- ============================================================
-- 01_create_database.sql
-- CSC15002 - Database Security Lab 03
-- Official database bootstrap for the Lab 03 branch.
-- ============================================================

USE master;
GO

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'QLSVNhom')
BEGIN
    CREATE DATABASE QLSVNhom
        COLLATE Vietnamese_CI_AS;
    PRINT N'Database QLSVNhom created.';
END
ELSE
    PRINT N'Database QLSVNhom already exists.';
GO

USE QLSVNhom;
GO

IF NOT EXISTS (
    SELECT 1
    FROM sys.symmetric_keys
    WHERE name = N'##MS_DatabaseMasterKey##'
)
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = N'Lab3@MasterKey!2024';
    PRINT N'Database master key created.';
END
ELSE
    PRINT N'Database master key already exists.';
GO
