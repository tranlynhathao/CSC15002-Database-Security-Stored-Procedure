-- ============================================================
-- 06_lab4_client_side_crypto_upgrade.sql
-- Upgrade an existing Lab 3 QLSVNhom database to the Lab 4 client-side crypto model.
--
-- Run this if your database already has Lab 3 data/procedures and you want to keep the
-- same database while switching the app to client-side hashing and encryption.
-- ============================================================

USE QLSVNhom;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

BEGIN TRY
    DECLARE @PubkeyConstraintName SYSNAME;
    DECLARE @PubkeyUniqueIndexName SYSNAME;
    DECLARE @PubkeyCheckConstraintName SYSNAME;
    DECLARE @Sql NVARCHAR(MAX);

    SELECT TOP (1) @PubkeyConstraintName = kc.name
    FROM sys.key_constraints kc
    JOIN sys.index_columns ic
      ON ic.object_id = kc.parent_object_id
     AND ic.index_id = kc.unique_index_id
    JOIN sys.columns c
      ON c.object_id = ic.object_id
     AND c.column_id = ic.column_id
    WHERE kc.parent_object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND c.name = N'PUBKEY';

    IF @PubkeyConstraintName IS NOT NULL
    BEGIN
        SET @Sql = N'ALTER TABLE dbo.NHANVIEN DROP CONSTRAINT [' + REPLACE(@PubkeyConstraintName, N']', N']]') + N']';
        EXEC(@Sql);
    END

    SELECT TOP (1) @PubkeyCheckConstraintName = cc.name
    FROM sys.check_constraints cc
    WHERE cc.parent_object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND cc.definition LIKE N'%PUBKEY%';

    IF @PubkeyCheckConstraintName IS NOT NULL
    BEGIN
        SET @Sql = N'ALTER TABLE dbo.NHANVIEN DROP CONSTRAINT [' + REPLACE(@PubkeyCheckConstraintName, N']', N']]') + N']';
        EXEC(@Sql);
    END

    SELECT TOP (1) @PubkeyUniqueIndexName = i.name
    FROM sys.indexes i
    JOIN sys.index_columns ic
      ON ic.object_id = i.object_id
     AND ic.index_id = i.index_id
    JOIN sys.columns c
      ON c.object_id = ic.object_id
     AND c.column_id = ic.column_id
    WHERE i.object_id = OBJECT_ID(N'dbo.NHANVIEN')
      AND i.is_unique = 1
      AND i.is_primary_key = 0
      AND i.is_unique_constraint = 0
      AND c.name = N'PUBKEY';

    IF @PubkeyUniqueIndexName IS NOT NULL
    BEGIN
        SET @Sql = N'DROP INDEX [' + REPLACE(@PubkeyUniqueIndexName, N']', N']]') + N'] ON dbo.NHANVIEN';
        EXEC(@Sql);
    END

    ALTER TABLE NHANVIEN ALTER COLUMN EMAIL VARCHAR(100) NULL;
    ALTER TABLE NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NULL;
    ALTER TABLE NHANVIEN ALTER COLUMN LUONG VARBINARY(MAX) NULL;
    ALTER TABLE NHANVIEN ALTER COLUMN MATKHAU VARBINARY(MAX) NOT NULL;
    ALTER TABLE BANGDIEM ALTER COLUMN DIEMTHI VARBINARY(MAX) NULL;

    DECLARE @PubNv001 VARCHAR(MAX) = '-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy9aYkaSE0xMcU8ZRmjd7JhTN2CHm6bdziq9yKb7rNvz0gIVD6sX70tZOpIGxwJ1BEHNTdjvOMbu5VZ2K0A0rWlG1wt6eg5AcQHmcjve2G77ZjN1kqb2KnYrc0GlBBSbCxjvvfbn2otJTrYA+llMx41KsIXUTNOSa5lFFC/2wgehL4bHNVb6YDWiVrwrk2ZGla8wAJFSDFWqVYxqIQ+t7DGnT/2uyKpIqbNLDLiURgoCPV/S0UTI1jE7yXvVFceWqk3OxjovUMY5lA3K6aXdDY20vzMXLO+ULEBtwXAvVoYoXnEKBcNQfa+iJ56RpiPJAAp7yxD7o84d1ijDXdADkxQIDAQAB-----END PUBLIC KEY-----';
    DECLARE @PubNv002 VARCHAR(MAX) = '-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoi8rrKjVJD0Imdb37LbAiwFwZ3yIj+3lv+y3GEMHd5dWb6ED7nOedMcNQ24uUyc/kwehf1BhNZ9kyf2CSHjjBW+Lph6NJYA+GyytQxhwUSDDuZH3WfliHOvkp1l6Ul/uO587aikl9gHTc/2Gvgxk0XKy5qKiRBdP4SYLmdDoSnzInR7JCSZF6+YHMUJaNvMY0wAvlgV/6N/bDQZCiH7LmCh0zR4ntBMsn6L3lk+4sE3Vs4GMDnuRah8fIFzkw0BMSgN/O7PuhH4kHLcEBSyyZ4FWth/NUf2iV9qXqe4sC3yX5DHKekSKE4ES/g9E5yfV2aWZJNNClKpndWJD+yujbQIDAQAB-----END PUBLIC KEY-----';
    DECLARE @LuongNv001B64 VARCHAR(MAX) = 'f42aOuAlAdV9mNP5dNF6w3eNfmAzuVKlPMN/vaHTuWFz9TBXpJz+agS0eULETuvc9KAQi3mb2sXTn+P+bFFzGJrMJUEDyt4GlrgY4feUS3a7rjS6GpWlt6Dw+qIbK7X0KcHAqUSoAP+MvqyE3niY6M3fJQLcTIvrpbF5gUNvEWACp1fnjBm1+WdknVDClAMhe8hDDbVY3hloOwGughHbC9ocQQORPuWd4x3BcMVUo4xC+LZxYj6yCw7O8RLjBsWKFQbtouRuH0nsR0moTFDBzO4C76Lzogi1PsAKnvgTjFg0mRKkMX3FM12Bi0efPQ64QlUA9UYW57h9U6DIAtaBsg==';
    DECLARE @LuongNv002B64 VARCHAR(MAX) = 'XqAZdGv68rw3cpQwFTugpmBXCIHF1HG3XUR+f7/kh09pxlsoyTO+WdAiZt0n6juiPvPRB26CVAArO5/GkkJXNaqB1yLkJKcPE6f+A0Pp8ePT//yTUvTz6ku6ZKaRtAkxMtsxtmXMwOffeQTGfQpYkx/Af8h2NN2Bmqhq3lFNGSogTltHPzLyPUsHJuxRmM4YvQcJmT6+2pSiJkNVqjC8TxcG5cT9FRvvBwgJNcND77Ol3bh5nntSUJbiALmrrU2y5ylWKmANx8+u1kgsHE0nCcOBfqrUUZO+y4s0Bac6Tb4DooHKDbB1fIMikCggrHdT4ZTtZr/I3uZkg3MIJuEa4Q==';
    DECLARE @LuongNv001 VARBINARY(MAX) = CAST(N'' AS XML).value('xs:base64Binary(sql:variable("@LuongNv001B64"))', 'VARBINARY(MAX)');
    DECLARE @LuongNv002 VARBINARY(MAX) = CAST(N'' AS XML).value('xs:base64Binary(sql:variable("@LuongNv002B64"))', 'VARBINARY(MAX)');

    UPDATE NHANVIEN
    SET EMAIL = 'a.carter@hcmus.vn',
        LUONG = @LuongNv001,
        PUBKEY = @PubNv001
    WHERE MANV = 'NV001';

    UPDATE NHANVIEN
    SET EMAIL = 'b.morgan@hcmus.vn',
        LUONG = @LuongNv002,
        PUBKEY = @PubNv002
    WHERE MANV = 'NV002';

    IF NOT EXISTS (
        SELECT 1
        FROM NHANVIEN
        WHERE PUBKEY IS NULL OR LTRIM(RTRIM(PUBKEY)) = ''
    )
    BEGIN
        ALTER TABLE NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NOT NULL;
        PRINT N'NHANVIEN.PUBKEY was finalized as VARCHAR(MAX) NOT NULL.';
    END
    ELSE
    BEGIN
        PRINT N'NHANVIEN.PUBKEY was expanded to VARCHAR(MAX), but NOT NULL was skipped because some rows still have blank public keys.';
    END

    PRINT N'Lab 4 upgrade script applied. NHANVIEN.PUBKEY now uses VARCHAR(MAX). Existing BANGDIEM rows were preserved.';
    PRINT N'If old Lab 3 grade rows were encrypted on the SQL Server side, they may remain undecryptable in the Lab 4 browser flow until those grades are re-entered by the owning employee.';
    PRINT N'Run 05_stored_procedures_part_d.sql again after this script.';
END TRY
BEGIN CATCH
    THROW;
END CATCH;
GO
