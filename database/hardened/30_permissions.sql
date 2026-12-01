-- ============================================================
-- 30_permissions.sql  (run as dbsec_migrator)
-- Least-privilege runtime role.
--   * EXECUTE is granted per procedure (not ON SCHEMA::dbo), so internal helpers such as
--     USP__AUDIT and any future administrative procedure are not reachable by default.
--   * Direct table access and metadata are explicitly denied. Ownership chaining (dbo procedure ->
--     dbo table) means these denials do not affect the approved procedures, while any later
--     accidental membership in db_datareader/db_datawriter is still overridden by DENY.
--   * The runtime principal is not a member of db_owner, db_datareader, db_datawriter or ddladmin.
-- ============================================================
USE QLSVNhom;
GO
SET NOCOUNT ON;
GO

IF DATABASE_PRINCIPAL_ID(N'app_runtime') IS NULL
    CREATE ROLE app_runtime AUTHORIZATION dbo;
GO

GRANT EXECUTE ON OBJECT::dbo.USP_HEALTH_PING                  TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_AUTH_GET_CREDENTIAL          TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_AUTH_UPGRADE_LEGACY_PASSWORD TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_AUTH_CHANGE_PASSWORD         TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_BOOTSTRAP_ADMIN          TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_CREATE                   TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_GET_SELF                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_GET_FOR_ADMIN            TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_LIST                     TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_SET_PUBKEY               TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_EMP_SET_SALARY               TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_CLASS_LIST                   TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_CLASS_CREATE                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_CLASS_UPDATE                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_CLASS_DELETE                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_STUDENT_LIST                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_STUDENT_CREATE               TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_STUDENT_UPDATE               TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_STUDENT_DELETE               TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_COURSE_LIST                  TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_GRADE_LIST                   TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_GRADE_GET_VERSION            TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_GRADE_UPSERT                 TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_AUDIT_WRITE                  TO app_runtime;
GRANT EXECUTE ON OBJECT::dbo.USP_AUDIT_LIST                   TO app_runtime;
GO

-- CONTROL and TAKE OWNERSHIP are deliberately NOT denied here: DENY CONTROL on the schema implies
-- DENY EXECUTE and would override the per-procedure grants above (verified: Msg 229 on every procedure).
-- Neither permission is granted to app_runtime, so it does not hold them.
DENY SELECT, INSERT, UPDATE, DELETE, REFERENCES, ALTER, VIEW DEFINITION
    ON SCHEMA::dbo TO app_runtime;
REVOKE CONTROL, TAKE OWNERSHIP ON SCHEMA::dbo FROM app_runtime;
DENY CREATE TABLE, CREATE PROCEDURE, CREATE VIEW, CREATE FUNCTION, CREATE SCHEMA TO app_runtime;
GO

ALTER ROLE app_runtime ADD MEMBER dbsec_app;
GO

PRINT N'Runtime role app_runtime configured; dbsec_app is its only member.';
GO
