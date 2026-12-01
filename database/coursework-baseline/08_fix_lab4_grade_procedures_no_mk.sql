-- ============================================================
-- 08_fix_lab4_grade_procedures_no_mk.sql
-- Recreate the active Lab 4 grade procedures so SQL Server no longer expects
-- any password parameter for grade retrieval.
--
-- Lab 4 rule:
-- - SQL Server stores and returns DIEMTHI as ciphertext only
-- - decryption happens only in the browser/client
-- ============================================================

USE QLSVNhom;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

CREATE OR ALTER PROCEDURE SP_GET_GRADES_BY_MASV
    @MASV NVARCHAR(20),
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV
    )
    BEGIN
        RAISERROR(N'You do not have permission to view grades for this student.', 16, 1);
        RETURN;
    END

    SELECT
        bd.MASV,
        bd.MAHP,
        hp.TENHP,
        bd.DIEMTHI
    FROM BANGDIEM bd
    JOIN HOCPHAN hp ON hp.MAHP = bd.MAHP
    WHERE bd.MASV = @MASV
    ORDER BY bd.MAHP;
END
GO

CREATE OR ALTER PROCEDURE SP_UPSERT_GRADE
    @MASV NVARCHAR(20),
    @MAHP NVARCHAR(20),
    @DIEMTHI VARBINARY(MAX),
    @MANV NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    IF @DIEMTHI IS NULL OR DATALENGTH(@DIEMTHI) = 0
    BEGIN
        RAISERROR(N'Encrypted exam score is required.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (
        SELECT 1
        FROM SINHVIEN sv
        JOIN LOP l ON l.MALOP = sv.MALOP
        WHERE sv.MASV = @MASV
          AND l.MANV = @MANV
    )
    BEGIN
        RAISERROR(N'You do not have permission to enter grades for this student.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM HOCPHAN WHERE MAHP = @MAHP)
    BEGIN
        RAISERROR(N'Course does not exist.', 16, 1);
        RETURN;
    END

    IF EXISTS (SELECT 1 FROM BANGDIEM WHERE MASV = @MASV AND MAHP = @MAHP)
    BEGIN
        UPDATE BANGDIEM
        SET DIEMTHI = @DIEMTHI
        WHERE MASV = @MASV
          AND MAHP = @MAHP;
    END
    ELSE
    BEGIN
        INSERT INTO BANGDIEM (MASV, MAHP, DIEMTHI)
        VALUES (@MASV, @MAHP, @DIEMTHI);
    END
END
GO

PRINT N'Lab 4 grade procedures recreated without @MK. SQL now returns DIEMTHI ciphertext only.';
GO
