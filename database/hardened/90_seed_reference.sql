-- ============================================================
-- 90_seed_reference.sql  (run as dbsec_migrator)
-- Reference data only. There are no seeded employee accounts or passwords: the first
-- administrator is created by the application from BOOTSTRAP_ADMIN_* environment variables
-- (see docs/security/DEPLOYMENT_SECURITY.md), and all demo data is synthetic.
-- ============================================================
USE QLSVNhom;
GO
SET NOCOUNT ON;
GO

MERGE dbo.HOCPHAN AS t
USING (VALUES
    ('HP001', N'Database Fundamentals', 3),
    ('HP002', N'Database Security', 3),
    ('HP003', N'Java Programming', 4),
    ('HP004', N'Computer Networks', 3),
    ('HP005', N'Operating Systems', 3)
) AS s (MAHP, TENHP, SOTC)
ON t.MAHP = s.MAHP
WHEN NOT MATCHED THEN INSERT (MAHP, TENHP, SOTC) VALUES (s.MAHP, s.TENHP, s.SOTC);
GO
