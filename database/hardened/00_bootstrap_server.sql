-- ============================================================
-- 00_bootstrap_server.sql
-- Run ONCE as a sysadmin (e.g. sa in a disposable container).
-- Creates the database and the two separate SQL Server identities:
--   dbsec_migrator : schema migrations (db_owner of QLSVNhom only)
--   dbsec_app      : runtime application principal (EXECUTE on approved procedures only, see 30_permissions.sql)
-- Passwords are sqlcmd scripting variables supplied at run time; they are never stored in the repository.
--   sqlcmd ... -v MIGRATOR_PASSWORD="..." APP_PASSWORD="..."
-- ============================================================
SET NOCOUNT ON;
GO

IF DB_ID(N'QLSVNhom') IS NULL
    CREATE DATABASE QLSVNhom;
GO

-- Required by sys.sp_verify_database_ledger (ledger digest verification, see scripts/ledger-digest.sh).
ALTER DATABASE QLSVNhom SET ALLOW_SNAPSHOT_ISOLATION ON;
GO

IF SUSER_ID(N'dbsec_migrator') IS NULL
    CREATE LOGIN dbsec_migrator WITH PASSWORD = N'$(MIGRATOR_PASSWORD)',
        DEFAULT_DATABASE = QLSVNhom, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN dbsec_migrator WITH PASSWORD = N'$(MIGRATOR_PASSWORD)';

IF SUSER_ID(N'dbsec_app') IS NULL
    CREATE LOGIN dbsec_app WITH PASSWORD = N'$(APP_PASSWORD)',
        DEFAULT_DATABASE = QLSVNhom, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN dbsec_app WITH PASSWORD = N'$(APP_PASSWORD)';
GO

-- The runtime login does not need to enumerate other databases on the instance.
DENY VIEW ANY DATABASE TO dbsec_app;
GO

USE QLSVNhom;
GO

IF USER_ID(N'dbsec_migrator') IS NULL
    CREATE USER dbsec_migrator FOR LOGIN dbsec_migrator;
ALTER ROLE db_owner ADD MEMBER dbsec_migrator;

IF USER_ID(N'dbsec_app') IS NULL
    CREATE USER dbsec_app FOR LOGIN dbsec_app;
GO

PRINT N'Bootstrap complete: database QLSVNhom, logins dbsec_migrator and dbsec_app.';
GO
