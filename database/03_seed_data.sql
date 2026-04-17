-- ============================================================
-- 03_seed_data.sql
-- CSC15002 - Database Security Lab 03
-- Official deterministic seed for the Lab 03 branch.
--
-- Dependencies:
-- - Run 04_stored_procedures_part_c_support.sql first so employee rows are
--   inserted through SP_INS_PUBLIC_NHANVIEN.
-- - Run 05_stored_procedures_part_d.sql first so grades are inserted through
--   SP_UPSERT_GRADE.
-- ============================================================

USE QLSVNhom;
GO

IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'PUBKEY_NV001')
    DROP ASYMMETRIC KEY PUBKEY_NV001;
GO
IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'PUBKEY_NV002')
    DROP ASYMMETRIC KEY PUBKEY_NV002;
GO
IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'NV001')
    DROP ASYMMETRIC KEY NV001;
GO
IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'NV002')
    DROP ASYMMETRIC KEY NV002;
GO

BEGIN TRY
    BEGIN TRANSACTION;

    DELETE FROM BANGDIEM;
    DELETE FROM SINHVIEN;
    DELETE FROM HOCPHAN;
    DELETE FROM LOP;
    DELETE FROM NHANVIEN;

    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0
        ROLLBACK TRANSACTION;
    THROW;
END CATCH;
GO

EXEC SP_INS_PUBLIC_NHANVIEN
    'NV001',
    N'Andrew Carter',
    'andrew.carter@hcmus.vn',
    15000000,
    N'andrewCarter',
    N'nv001pass';
GO

EXEC SP_INS_PUBLIC_NHANVIEN
    'NV002',
    N'Bella Morgan',
    'bella.morgan@hcmus.vn',
    16000000,
    N'bellaMorgan',
    N'nv002pass';
GO

INSERT INTO LOP (MALOP, TENLOP, MANV)
VALUES
    ('L001', N'Computer Science K21', 'NV001'),
    ('L002', N'Computer Science K22', 'NV001'),
    ('L003', N'Information Systems K21', 'NV002'),
    ('L004', N'Information Systems K22', 'NV002');
GO

INSERT INTO HOCPHAN (MAHP, TENHP, SOTC)
VALUES
    ('HP001', N'Database Fundamentals', 3),
    ('HP002', N'Database Security', 3),
    ('HP003', N'Java Programming', 3),
    ('HP004', N'Computer Networks', 2),
    ('HP005', N'Operating Systems', 3);
GO

INSERT INTO SINHVIEN (MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, MATKHAU)
VALUES
    ('SV001', N'Alice Parker', '2002-01-15', N'Hanoi', 'L001', N'aliceParker', HASHBYTES('SHA1', N'sv@123')),
    ('SV002', N'Brian Foster', '2002-03-22', N'Ho Chi Minh City', 'L001', N'brianFoster', HASHBYTES('SHA1', N'sv@123')),
    ('SV003', N'Chloe Bennett', '2001-11-05', N'Da Nang', 'L001', N'chloeBennett', HASHBYTES('SHA1', N'sv@123')),
    ('SV004', N'David Brooks', '2002-07-18', N'Hue', 'L002', N'davidBrooks', HASHBYTES('SHA1', N'sv@123')),
    ('SV005', N'Emma Collins', '2003-02-28', N'Can Tho', 'L002', N'emmaCollins', HASHBYTES('SHA1', N'sv@123')),
    ('SV006', N'Frank Turner', '2002-09-10', N'Hai Phong', 'L002', N'frankTurner', HASHBYTES('SHA1', N'sv@123')),
    ('SV007', N'Grace Simmons', '2001-05-25', N'Nam Dinh', 'L003', N'graceSimmons', HASHBYTES('SHA1', N'sv@123')),
    ('SV008', N'Henry Ward', '2002-12-01', N'Vinh', 'L003', N'henryWard', HASHBYTES('SHA1', N'sv@123')),
    ('SV009', N'Isla Turner', '2001-08-14', N'Thai Binh', 'L003', N'islaTurner', HASHBYTES('SHA1', N'sv@123')),
    ('SV010', N'Jack Hughes', '2003-04-03', N'Binh Duong', 'L004', N'jackHughes', HASHBYTES('SHA1', N'sv@123')),
    ('SV011', N'Katie Reed', '2002-06-19', N'Dong Nai', 'L004', N'katieReed', HASHBYTES('SHA1', N'sv@123')),
    ('SV012', N'Liam Cooper', '2001-10-30', N'Binh Thuan', 'L004', N'liamCooper', HASHBYTES('SHA1', N'sv@123'));
GO

EXEC SP_UPSERT_GRADE 'SV001', 'HP001', 8.50, 'NV001';
EXEC SP_UPSERT_GRADE 'SV001', 'HP002', 7.75, 'NV001';
EXEC SP_UPSERT_GRADE 'SV004', 'HP003', 9.00, 'NV001';
EXEC SP_UPSERT_GRADE 'SV005', 'HP005', 8.25, 'NV001';
EXEC SP_UPSERT_GRADE 'SV007', 'HP001', 8.00, 'NV002';
EXEC SP_UPSERT_GRADE 'SV008', 'HP004', 7.50, 'NV002';
EXEC SP_UPSERT_GRADE 'SV010', 'HP002', 9.25, 'NV002';
EXEC SP_UPSERT_GRADE 'SV011', 'HP003', 8.75, 'NV002';
GO

PRINT N'Lab 03 sample data seeded successfully.';
PRINT N'Sample employee login accounts for the official Lab 03 flow:';
PRINT N'  TENDN: andrewCarter | MK: nv001pass | MANV/PUBKEY: NV001';
PRINT N'  TENDN: bellaMorgan  | MK: nv002pass | MANV/PUBKEY: NV002';
PRINT N'Sample student password for seeded records: sv@123';
GO
