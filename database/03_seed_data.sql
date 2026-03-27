-- ============================================================
-- 03_seed_data.sql
-- CSC15002 - Database Security Lab 3 - Question D
--
-- Purpose:
-- - Seed deterministic demo data for the Spring Boot web app
-- - Create the employee asymmetric keys required for grade encryption
-- - Keep the script rerunnable on the live QLSVNhom schema
--
-- Important live-schema notes:
-- - NHANVIEN.EMAIL is VARCHAR(20), so seed emails must stay short
-- - NHANVIEN.LUONG is VARBINARY(MAX), so salary is stored as ASCII bytes
-- - SQL Server 2022 on the target server rejects RSA_512/RSA_1024 for
--   CREATE ASYMMETRIC KEY, so the script uses RSA_2048 while keeping the
--   required SQL Server asymmetric-key encryption flow intact
-- ============================================================

USE QLSVNhom;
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

IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'PUBKEY_NV001')
    DROP ASYMMETRIC KEY PUBKEY_NV001;
GO

CREATE ASYMMETRIC KEY PUBKEY_NV001
WITH ALGORITHM = RSA_2048
ENCRYPTION BY PASSWORD = N'Lab3AsymKey@2026';
GO

IF EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = N'PUBKEY_NV002')
    DROP ASYMMETRIC KEY PUBKEY_NV002;
GO

CREATE ASYMMETRIC KEY PUBKEY_NV002
WITH ALGORITHM = RSA_2048
ENCRYPTION BY PASSWORD = N'Lab3AsymKey@2026';
GO

BEGIN TRY
    BEGIN TRANSACTION;

    INSERT INTO NHANVIEN (MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)
    VALUES
        ('NV001', N'Andrew Carter', 'a.carter@hcmus.vn', CONVERT(VARBINARY(MAX), '15000000'), N'andrewCarter', HASHBYTES('SHA1', N'nv001pass'), 'PUBKEY_NV001'),
        ('NV002', N'Bella Morgan', 'b.morgan@hcmus.vn', CONVERT(VARBINARY(MAX), '16000000'), N'bellaMorgan', HASHBYTES('SHA1', N'nv002pass'), 'PUBKEY_NV002');

    INSERT INTO LOP (MALOP, TENLOP, MANV)
    VALUES
        ('L001', N'Computer Science K21', 'NV001'),
        ('L002', N'Computer Science K22', 'NV001'),
        ('L003', N'Information Systems K21', 'NV002'),
        ('L004', N'Information Systems K22', 'NV002');

    INSERT INTO HOCPHAN (MAHP, TENHP, SOTC)
    VALUES
        ('HP001', N'Database Fundamentals', 3),
        ('HP002', N'Database Security', 3),
        ('HP003', N'Java Programming', 3),
        ('HP004', N'Computer Networks', 2),
        ('HP005', N'Operating Systems', 3);

    INSERT INTO SINHVIEN (MASV, HOTEN, NGAYSINH, DIACHI, MALOP, TENDN, MATKHAU)
    VALUES
        (N'SV001', N'Alice Parker', '2002-01-15', N'Hanoi', N'L001', N'aliceParker', HASHBYTES('SHA1', N'sv@123')),
        (N'SV002', N'Brian Foster', '2002-03-22', N'Ho Chi Minh City', N'L001', N'brianFoster', HASHBYTES('SHA1', N'sv@123')),
        (N'SV003', N'Chloe Bennett', '2001-11-05', N'Da Nang', N'L001', N'chloeBennett', HASHBYTES('SHA1', N'sv@123')),
        (N'SV004', N'David Brooks', '2002-07-18', N'Hue', N'L002', N'davidBrooks', HASHBYTES('SHA1', N'sv@123')),
        (N'SV005', N'Emma Collins', '2003-02-28', N'Can Tho', N'L002', N'emmaCollins', HASHBYTES('SHA1', N'sv@123')),
        (N'SV006', N'Frank Turner', '2002-09-10', N'Hai Phong', N'L002', N'frankTurner', HASHBYTES('SHA1', N'sv@123')),
        (N'SV007', N'Grace Simmons', '2001-05-25', N'Nam Dinh', N'L003', N'graceSimmons', HASHBYTES('SHA1', N'sv@123')),
        (N'SV008', N'Henry Ward', '2002-12-01', N'Vinh', N'L003', N'henryWard', HASHBYTES('SHA1', N'sv@123')),
        (N'SV009', N'Isla Turner', '2001-08-14', N'Thai Binh', N'L003', N'islaTurner', HASHBYTES('SHA1', N'sv@123')),
        (N'SV010', N'Jack Hughes', '2003-04-03', N'Binh Duong', N'L004', N'jackHughes', HASHBYTES('SHA1', N'sv@123')),
        (N'SV011', N'Katie Reed', '2002-06-19', N'Dong Nai', N'L004', N'katieReed', HASHBYTES('SHA1', N'sv@123')),
        (N'SV012', N'Liam Cooper', '2001-10-30', N'Binh Thuan', N'L004', N'liamCooper', HASHBYTES('SHA1', N'sv@123'));

    INSERT INTO BANGDIEM (MASV, MAHP, DIEMTHI)
    VALUES
        (N'SV001', 'HP001', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV001'), CONVERT(VARBINARY(50), '8.50'))),
        (N'SV001', 'HP002', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV001'), CONVERT(VARBINARY(50), '7.75'))),
        (N'SV004', 'HP003', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV001'), CONVERT(VARBINARY(50), '9.00'))),
        (N'SV005', 'HP005', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV001'), CONVERT(VARBINARY(50), '8.25'))),
        (N'SV007', 'HP001', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV002'), CONVERT(VARBINARY(50), '8.00'))),
        (N'SV008', 'HP004', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV002'), CONVERT(VARBINARY(50), '7.50'))),
        (N'SV010', 'HP002', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV002'), CONVERT(VARBINARY(50), '9.25'))),
        (N'SV011', 'HP003', ENCRYPTBYASYMKEY(ASYMKEY_ID(N'PUBKEY_NV002'), CONVERT(VARBINARY(50), '8.75')));

    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0
        ROLLBACK TRANSACTION;
    THROW;
END CATCH;
GO

IF (SELECT COUNT(*) FROM NHANVIEN) <> 2
    RAISERROR(N'Seed verification failed: expected 2 employees.', 16, 1);

IF (SELECT COUNT(*) FROM LOP) <> 4
    RAISERROR(N'Seed verification failed: expected 4 classes.', 16, 1);

IF (SELECT COUNT(*) FROM SINHVIEN) <> 12
    RAISERROR(N'Seed verification failed: expected 12 students.', 16, 1);

IF (SELECT COUNT(*) FROM HOCPHAN) <> 5
    RAISERROR(N'Seed verification failed: expected 5 courses.', 16, 1);

IF (SELECT COUNT(*) FROM BANGDIEM) <> 8
    RAISERROR(N'Seed verification failed: expected 8 encrypted grade rows.', 16, 1);
GO

PRINT N'Sample data loaded successfully on QLSVNhom.';
PRINT N'Seed summary: 2 employees, 4 classes, 12 students, 5 courses, 8 encrypted grade rows.';
PRINT N'Sample employee accounts:';
PRINT N'  MANV: NV001 | Password: nv001pass | Manages: L001, L002 | PUBKEY: PUBKEY_NV001';
PRINT N'  MANV: NV002 | Password: nv002pass | Manages: L003, L004 | PUBKEY: PUBKEY_NV002';
PRINT N'Sample student password for seeded records: sv@123';
PRINT N'Next required steps for the web app: run 04_stored_procedures_part_c_support.sql and 05_stored_procedures_part_d.sql.';
GO
