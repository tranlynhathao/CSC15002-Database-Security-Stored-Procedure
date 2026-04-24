package com.lab3.dbsecurity.lab4;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class Lab04ContractTest {

  @Test
  void activeSelectProcedureShouldMatchLab04Contract() throws IOException {
    String sql = read("database/05_stored_procedures_part_d.sql");
    String proc = extractProcedure(sql, "SP_SEL_PUBLIC_ENCRYPT_NHANVIEN");

    assertTrue(proc.contains("@TENDN NVARCHAR(100)"));
    assertTrue(proc.contains("@MK    VARBINARY(MAX)"));
    assertTrue(proc.contains("WHERE TENDN = @TENDN"));
    assertTrue(proc.contains("AND MATKHAU = @MK"));
    assertTrue(proc.contains("SELECT MANV, HOTEN, EMAIL, LUONG"));
    assertFalse(proc.contains("PUBKEY"));
    assertFalse(proc.contains("ENCRYPTBYASYMKEY"));
    assertFalse(proc.contains("DECRYPTBYASYMKEY"));
    assertFalse(proc.contains("HASHBYTES"));
  }

  @Test
  void insertProcedureShouldStoreClientSideValuesDirectly() throws IOException {
    String sql = read("database/05_stored_procedures_part_d.sql");
    String proc = extractProcedure(sql, "SP_INS_PUBLIC_ENCRYPT_NHANVIEN");

    assertTrue(proc.contains("@MANV  NVARCHAR(20)"));
    assertTrue(proc.contains("@HOTEN NVARCHAR(100)"));
    assertTrue(proc.contains("@EMAIL NVARCHAR(100)"));
    assertTrue(proc.contains("@LUONG VARBINARY(MAX)"));
    assertTrue(proc.contains("@TENDN NVARCHAR(100)"));
    assertTrue(proc.contains("@MK    VARBINARY(MAX)"));
    assertTrue(proc.contains("@PUB   VARCHAR(MAX)"));
    assertTrue(proc.contains("VALUES (@MANV, @HOTEN, @EMAIL, @LUONG, @TENDN, @MK, @PUB)"));
    assertFalse(proc.contains("HASHBYTES"));
    assertFalse(proc.contains("ENCRYPTBYASYMKEY"));
  }

  @Test
  void activeSchemaAndMigrationShouldUsePubkeyVarcharMax() throws IOException {
    String createTables = read("database/02_create_tables.sql");
    String upgrade = read("database/06_lab4_client_side_crypto_upgrade.sql");
    String targetedMigration = read("database/07_fix_nhanvien_pubkey_varchar_max.sql");

    assertTrue(createTables.contains("PUBKEY   VARCHAR(MAX)"));
    assertTrue(upgrade.contains("ALTER TABLE NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NULL;"));
    assertTrue(targetedMigration.contains("ALTER TABLE dbo.NHANVIEN ALTER COLUMN PUBKEY VARCHAR(MAX) NULL;"));
    assertFalse(createTables.contains("PUBKEY   VARCHAR(500)"));
  }

  @Test
  void activeRuntimeAndSeedScriptsShouldNotUseHashbytes() throws IOException {
    assertFalse(read("database/03_seed_data.sql").contains("HASHBYTES"));
    assertFalse(read("database/05_stored_procedures_part_d.sql").contains("HASHBYTES"));
  }

  @Test
  void deprecatedSupportSqlShouldBeMarkedAsNotUsedByWebApp() throws IOException {
    String sql = read("database/04_stored_procedures_part_c_support.sql");
    assertTrue(sql.contains("not used for the question (d) web app"));
  }

  @Test
  void loginFlowShouldUseUsernameAndRequiredSelectProcedure() throws IOException {
    String authRepo =
        read("src/main/java/com/lab3/dbsecurity/repository/AuthRepository.java");
    String loginHtml = read("src/main/resources/static/login.html");

    assertTrue(authRepo.contains("SP_SEL_PUBLIC_ENCRYPT_NHANVIEN"));
    assertFalse(authRepo.contains("\"SP_LOGIN\""));
    assertTrue(loginHtml.contains("Username (TENDN)"));
    assertTrue(loginHtml.contains("{ tendn, matkhauHash }"));
  }

  @Test
  void backendDtosShouldAcceptOnlyEncryptedSensitiveFields() throws IOException {
    String employeeDto =
        read("src/main/java/com/lab3/dbsecurity/dto/EmployeeCreateRequest.java");
    String gradeDto =
        read("src/main/java/com/lab3/dbsecurity/dto/EncryptedGradeRequest.java");

    assertTrue(employeeDto.contains("private String luongEncrypted;"));
    assertFalse(employeeDto.contains("luongPlain"));
    assertFalse(employeeDto.contains("@Size(max = 500"));
    assertTrue(gradeDto.contains("private String diemthiEncrypted;"));
    assertFalse(gradeDto.contains("diemthiPlain"));
  }

  @Test
  void clientGradeEncryptionShouldBindContextAndVerifyIntegrity() throws IOException {
    String gradesJs = read("src/main/resources/static/assets/js/grades.js");

    assertTrue(gradesJs.contains("function buildEncryptedGradePayload"));
    assertTrue(gradesJs.contains("masv: normalizeCode(payload.masv)"));
    assertTrue(gradesJs.contains("mahp: normalizeCode(payload.mahp)"));
    assertTrue(gradesJs.contains("manv: normalizeCode(employee?.manv)"));
    assertTrue(gradesJs.contains("function decodeVerifiedGradePayload"));
    assertTrue(gradesJs.contains("Integrity check failed"));
  }

  @Test
  void gradeProceduresShouldNotRequireMkOrSqlSideDecryption() throws IOException {
    String sql = read("database/05_stored_procedures_part_d.sql");
    String getGradesProc = extractProcedure(sql, "SP_GET_GRADES_BY_MASV");
    String upsertProc = extractProcedure(sql, "SP_UPSERT_GRADE");
    String gradeRepository = read("src/main/java/com/lab3/dbsecurity/repository/GradeRepository.java");

    assertTrue(getGradesProc.contains("@MASV NVARCHAR(20)"));
    assertTrue(getGradesProc.contains("@MANV NVARCHAR(20)"));
    assertFalse(getGradesProc.contains("@MK"));
    assertTrue(getGradesProc.contains("bd.DIEMTHI"));
    assertFalse(getGradesProc.contains("DECRYPTBYASYMKEY"));
    assertFalse(getGradesProc.contains("OPEN SYMMETRIC KEY"));

    assertTrue(upsertProc.contains("@MANV NVARCHAR(20)"));
    assertFalse(upsertProc.contains("@MK"));
    assertFalse(upsertProc.contains("ENCRYPTBYASYMKEY"));

    assertTrue(gradeRepository.contains("new SqlParameter(\"MANV\", Types.NVARCHAR)"));
    assertFalse(gradeRepository.contains("MANV_QL"));
    assertFalse(gradeRepository.contains("\"MK\""));
  }

  private String read(String relativePath) throws IOException {
    return Files.readString(Path.of(relativePath));
  }

  private String extractProcedure(String sql, String procedureName) {
    int start = sql.indexOf("CREATE OR ALTER PROCEDURE " + procedureName);
    int end = sql.indexOf("\nGO", start);
    return start >= 0 && end > start ? sql.substring(start, end) : "";
  }
}
