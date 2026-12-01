-- ============================================================
-- 40_sql_server_audit.sql  (run as a sysadmin)
-- SQL Server Audit writes to files outside the database, so a change made directly in the
-- database (for example a DBA editing BANGDIEM or granting permissions) is recorded even though it
-- bypasses the application and its AUDIT_LOG table.
--
-- Limitation: a sysadmin can disable or drop the audit. That act is itself captured by
-- AUDIT_CHANGE_GROUP, but only while the audit is running and only if the files are shipped to a
-- destination the sysadmin cannot modify. See docs/security/THREAT_MODEL.md.
--   sqlcmd ... -v AUDIT_PATH="/var/opt/mssql/audit/"
-- ============================================================
USE master;
GO
SET NOCOUNT ON;
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_audits WHERE name = N'DBSEC_AUDIT')
    CREATE SERVER AUDIT DBSEC_AUDIT
        TO FILE (FILEPATH = N'$(AUDIT_PATH)', MAXSIZE = 64 MB, MAX_ROLLOVER_FILES = 20, RESERVE_DISK_SPACE = OFF)
        WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE);
GO
ALTER SERVER AUDIT DBSEC_AUDIT WITH (STATE = ON);
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name = N'DBSEC_SERVER_SPEC')
    CREATE SERVER AUDIT SPECIFICATION DBSEC_SERVER_SPEC
        FOR SERVER AUDIT DBSEC_AUDIT
        ADD (FAILED_LOGIN_GROUP),
        ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP),
        ADD (SERVER_PRINCIPAL_CHANGE_GROUP),
        ADD (SERVER_PERMISSION_CHANGE_GROUP),
        ADD (LOGIN_CHANGE_PASSWORD_GROUP),
        ADD (AUDIT_CHANGE_GROUP)
        WITH (STATE = ON);
GO

USE QLSVNhom;
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name = N'DBSEC_DB_SPEC')
    CREATE DATABASE AUDIT SPECIFICATION DBSEC_DB_SPEC
        FOR SERVER AUDIT DBSEC_AUDIT
        ADD (DATABASE_ROLE_MEMBER_CHANGE_GROUP),
        ADD (DATABASE_PERMISSION_CHANGE_GROUP),
        ADD (SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP),
        ADD (DATABASE_PRINCIPAL_CHANGE_GROUP),
        ADD (SCHEMA_OBJECT_CHANGE_GROUP),
        ADD (INSERT, UPDATE, DELETE ON OBJECT::dbo.BANGDIEM BY public),
        ADD (INSERT, UPDATE, DELETE ON OBJECT::dbo.NHANVIEN BY public)
        WITH (STATE = ON);
GO

PRINT N'SQL Server Audit DBSEC_AUDIT enabled.';
GO
