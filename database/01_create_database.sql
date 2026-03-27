-- ============================================================
-- 01_create_database.sql
-- CSC15002 - Database Security Lab 3 - Question D
--
-- Run this script as SA or a user with CREATE DATABASE permission.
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

-- ============================================================
-- Database Master Key (required to protect asymmetric keys)
-- Change the password to something secure.
-- ============================================================
IF NOT EXISTS (
    SELECT * FROM sys.symmetric_keys
    WHERE name = N'##MS_DatabaseMasterKey##'
)
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = N'Lab3@MasterKey!2024';
    PRINT N'Database Master Key created.';
END
ELSE
    PRINT N'Database Master Key already exists.';
GO
