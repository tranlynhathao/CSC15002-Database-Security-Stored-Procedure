-- ============================================================
-- 03_seed_data.sql
-- CSC15002 - Database Security Lab 4
--
-- Seed data for the upgraded Lab 4 application.
-- Employee passwords are stored as SHA1 hashes.
-- Employee salaries are already RSA-encrypted before insertion.
-- Public keys below are real client-style RSA 2048 public keys in single-line PEM form.
-- ============================================================

USE QLSVNhom;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

BEGIN TRY
    DECLARE @PubNv001 VARCHAR(500) = '-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy9aYkaSE0xMcU8ZRmjd7JhTN2CHm6bdziq9yKb7rNvz0gIVD6sX70tZOpIGxwJ1BEHNTdjvOMbu5VZ2K0A0rWlG1wt6eg5AcQHmcjve2G77ZjN1kqb2KnYrc0GlBBSbCxjvvfbn2otJTrYA+llMx41KsIXUTNOSa5lFFC/2wgehL4bHNVb6YDWiVrwrk2ZGla8wAJFSDFWqVYxqIQ+t7DGnT/2uyKpIqbNLDLiURgoCPV/S0UTI1jE7yXvVFceWqk3OxjovUMY5lA3K6aXdDY20vzMXLO+ULEBtwXAvVoYoXnEKBcNQfa+iJ56RpiPJAAp7yxD7o84d1ijDXdADkxQIDAQAB-----END PUBLIC KEY-----';
    DECLARE @PubNv002 VARCHAR(500) = '-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoi8rrKjVJD0Imdb37LbAiwFwZ3yIj+3lv+y3GEMHd5dWb6ED7nOedMcNQ24uUyc/kwehf1BhNZ9kyf2CSHjjBW+Lph6NJYA+GyytQxhwUSDDuZH3WfliHOvkp1l6Ul/uO587aikl9gHTc/2Gvgxk0XKy5qKiRBdP4SYLmdDoSnzInR7JCSZF6+YHMUJaNvMY0wAvlgV/6N/bDQZCiH7LmCh0zR4ntBMsn6L3lk+4sE3Vs4GMDnuRah8fIFzkw0BMSgN/O7PuhH4kHLcEBSyyZ4FWth/NUf2iV9qXqe4sC3yX5DHKekSKE4ES/g9E5yfV2aWZJNNClKpndWJD+yujbQIDAQAB-----END PUBLIC KEY-----';
    DECLARE @LuongNv001B64 VARCHAR(MAX) = 'f42aOuAlAdV9mNP5dNF6w3eNfmAzuVKlPMN/vaHTuWFz9TBXpJz+agS0eULETuvc9KAQi3mb2sXTn+P+bFFzGJrMJUEDyt4GlrgY4feUS3a7rjS6GpWlt6Dw+qIbK7X0KcHAqUSoAP+MvqyE3niY6M3fJQLcTIvrpbF5gUNvEWACp1fnjBm1+WdknVDClAMhe8hDDbVY3hloOwGughHbC9ocQQORPuWd4x3BcMVUo4xC+LZxYj6yCw7O8RLjBsWKFQbtouRuH0nsR0moTFDBzO4C76Lzogi1PsAKnvgTjFg0mRKkMX3FM12Bi0efPQ64QlUA9UYW57h9U6DIAtaBsg==';
    DECLARE @LuongNv002B64 VARCHAR(MAX) = 'XqAZdGv68rw3cpQwFTugpmBXCIHF1HG3XUR+f7/kh09pxlsoyTO+WdAiZt0n6juiPvPRB26CVAArO5/GkkJXNaqB1yLkJKcPE6f+A0Pp8ePT//yTUvTz6ku6ZKaRtAkxMtsxtmXMwOffeQTGfQpYkx/Af8h2NN2Bmqhq3lFNGSogTltHPzLyPUsHJuxRmM4YvQcJmT6+2pSiJkNVqjC8TxcG5cT9FRvvBwgJNcND77Ol3bh5nntSUJbiALmrrU2y5ylWKmANx8+u1kgsHE0nCcOBfqrUUZO+y4s0Bac6Tb4DooHKDbB1fIMikCggrHdT4ZTtZr/I3uZkg3MIJuEa4Q==';
    DECLARE @LuongNv001 VARBINARY(MAX) = CAST(N'' AS XML).value('xs:base64Binary(sql:variable("@LuongNv001B64"))', 'VARBINARY(MAX)');
    DECLARE @LuongNv002 VARBINARY(MAX) = CAST(N'' AS XML).value('xs:base64Binary(sql:variable("@LuongNv002B64"))', 'VARBINARY(MAX)');

    BEGIN TRANSACTION;

    DELETE FROM BANGDIEM;
    DELETE FROM SINHVIEN;
    DELETE FROM HOCPHAN;
    DELETE FROM LOP;
    DELETE FROM NHANVIEN;

    INSERT INTO NHANVIEN (MANV, HOTEN, EMAIL, LUONG, TENDN, MATKHAU, PUBKEY)
    VALUES
        ('NV001', N'Andrew Carter', 'a.carter@hcmus.vn', @LuongNv001, N'andrewCarter', HASHBYTES('SHA1', N'nv001pass'), @PubNv001),
        ('NV002', N'Bella Morgan', 'b.morgan@hcmus.vn', @LuongNv002, N'bellaMorgan', HASHBYTES('SHA1', N'nv002pass'), @PubNv002);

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

    IF (SELECT COUNT(*) FROM NHANVIEN) <> 2
        RAISERROR(N'Seed verification failed: expected 2 employees.', 16, 1);

    IF (SELECT COUNT(*) FROM LOP) <> 4
        RAISERROR(N'Seed verification failed: expected 4 classes.', 16, 1);

    IF (SELECT COUNT(*) FROM SINHVIEN) <> 12
        RAISERROR(N'Seed verification failed: expected 12 students.', 16, 1);

    IF (SELECT COUNT(*) FROM HOCPHAN) <> 5
        RAISERROR(N'Seed verification failed: expected 5 courses.', 16, 1);

    IF (SELECT COUNT(*) FROM BANGDIEM) <> 0
        RAISERROR(N'Seed verification failed: expected 0 grade rows for Lab 4.', 16, 1);

    COMMIT TRANSACTION;

    PRINT N'Lab 4 sample data loaded successfully on QLSVNhom.';
    PRINT N'Seed summary: 2 employees, 4 classes, 12 students, 5 courses, 0 grade rows.';
    PRINT N'Sample employee accounts:';
    PRINT N'  MANV: NV001 | Password: nv001pass | Manages: L001, L002';
    PRINT N'  MANV: NV002 | Password: nv002pass | Manages: L003, L004';
    PRINT N'Sample student password for seeded records: sv@123';
    PRINT N'Next required step for Lab 4: run 05_stored_procedures_part_d.sql.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0
        ROLLBACK TRANSACTION;
    THROW;
END CATCH;
GO
