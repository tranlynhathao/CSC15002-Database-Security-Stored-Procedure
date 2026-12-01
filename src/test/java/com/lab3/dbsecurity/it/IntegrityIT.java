package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * F1: a database administrator (sa) modifies stored records directly. Each attack mirrors one in
 * security/repro/baseline/reproduce.sh, which succeeds against the coursework build.
 */
class IntegrityIT extends AbstractSqlServerIT {

  @Test
  void legitimateGradeIsSignedAndVerified() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    Response saved = saveGrade(lecturer, "HP001", "4.5");
    assertThat(saved.status()).isEqualTo(200);
    JsonNode g = grade(lecturer, "HP001");
    assertThat(g.get("integrity").asString()).isEqualTo("VERIFIED");
    assertThat(g.get("version").asInt()).isEqualTo(1);
    assertThat(g.get("updatedBy").asString()).isEqualTo(lecturer.staff().manv());
    assertThat(g.get("diemthiEncrypted").asString()).isNotBlank();
  }

  @Test
  void dbaForgedCiphertextUsingThePublicKeyIsRejected() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP001", "4.5");
    // The baseline attack: encrypt a new payload to the public key stored in the same database.
    String forgedPayload = "{\"masv\":\"" + lecturer.masv() + "\",\"mahp\":\"HP001\",\"manv\":\"" + lecturer.staff().manv() + "\",\"diemthi\":\"10\"}";
    byte[] forged = java.util.Base64.getDecoder().decode(encrypt(lecturer.staff().encryptionKey().getPublic(), forgedPayload));
    update("sa", "UPDATE dbo.BANGDIEM SET DIEMTHI = ? WHERE MASV = ? AND MAHP = 'HP001'", forged, lecturer.masv());

    JsonNode g = grade(lecturer, "HP001");
    assertThat(g.get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
    assertThat(g.get("diemthiEncrypted").isNull()).isTrue(); // the forged ciphertext is not handed to the browser
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.AUDIT_LOG WHERE ACTION = 'INTEGRITY.GRADE_VERIFY' AND TARGET_ID = ? AND DETAIL LIKE 'status=INVALID_SIGNATURE%'",
        lecturer.masv() + "/HP001").get(0).get(0)).isNotEqualTo(0);
  }

  @Test
  void dbaChangingSignerVersionOrSignatureIsDetected() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP001", "7");
    saveGrade(lecturer, "HP002", "7");
    saveGrade(lecturer, "HP003", "7");
    update("sa", "UPDATE dbo.BANGDIEM SET UPDATED_BY = 'ADM01' WHERE MASV = ? AND MAHP = 'HP001'", lecturer.masv());
    update("sa", "UPDATE dbo.BANGDIEM SET VERSION = VERSION + 5 WHERE MASV = ? AND MAHP = 'HP002'", lecturer.masv());
    update("sa", "UPDATE dbo.BANGDIEM SET SIG = 0x00 WHERE MASV = ? AND MAHP = 'HP003'", lecturer.masv());
    assertThat(grade(lecturer, "HP001").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
    assertThat(grade(lecturer, "HP002").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
    assertThat(grade(lecturer, "HP003").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
  }

  @Test
  void copyingAValidSignedRowToAnotherStudentOrCourseFails() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP001", "9.5");
    saveGrade(lecturer, "HP002", "2");
    // Copy the complete signed HP001 row (ciphertext, version, key id, signature) over HP002.
    update("sa",
        "UPDATE t SET t.DIEMTHI = s.DIEMTHI, t.VERSION = s.VERSION, t.SIG_KID = s.SIG_KID, t.SIG = s.SIG "
            + "FROM dbo.BANGDIEM t JOIN dbo.BANGDIEM s ON s.MASV = t.MASV AND s.MAHP = 'HP001' WHERE t.MASV = ? AND t.MAHP = 'HP002'",
        lecturer.masv());
    assertThat(grade(lecturer, "HP002").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
    assertThat(grade(lecturer, "HP001").get("integrity").asString()).isEqualTo("VERIFIED");
  }

  @Test
  void restoringAnOlderCorrectlySignedVersionIsDetectedAsRollback() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP001", "3");
    List<Object> v1 = query("sa", "SELECT DIEMTHI, VERSION, SIG_KID, SIG, UPDATED_BY FROM dbo.BANGDIEM WHERE MASV = ? AND MAHP = 'HP001'", lecturer.masv()).get(0);
    saveGrade(lecturer, "HP001", "8");
    assertThat(grade(lecturer, "HP001").get("version").asInt()).isEqualTo(2);

    update("sa", "UPDATE dbo.BANGDIEM SET DIEMTHI = ?, VERSION = ?, SIG_KID = ?, SIG = ?, UPDATED_BY = ? WHERE MASV = ? AND MAHP = 'HP001'",
        v1.get(0), v1.get(1), v1.get(2), v1.get(3), v1.get(4), lecturer.masv());
    JsonNode g = grade(lecturer, "HP001");
    assertThat(g.get("integrity").asString()).isEqualTo("ROLLBACK_DETECTED");
    assertThat(g.get("version").asInt()).isEqualTo(1);

    // The next legitimate write gets a version above the checkpoint and verifies again.
    saveGrade(lecturer, "HP001", "8");
    JsonNode repaired = grade(lecturer, "HP001");
    assertThat(repaired.get("integrity").asString()).isEqualTo("VERIFIED");
    assertThat(repaired.get("version").asInt()).isEqualTo(3);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.AUDIT_LOG WHERE ACTION = 'INTEGRITY.CHECKPOINT_AHEAD' AND TARGET_ID = ?",
        "GRADE/" + lecturer.masv() + "/HP001").get(0).get(0)).isEqualTo(1);
  }

  @Test
  void deletingAGradeDirectlyIsReportedAsMissing() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP004", "6");
    update("sa", "DELETE FROM dbo.BANGDIEM WHERE MASV = ? AND MAHP = 'HP004'", lecturer.masv());
    assertThat(grade(lecturer, "HP004").get("integrity").asString()).isEqualTo("MISSING");
  }

  @Test
  void substitutedPublicKeyIsDetectedAndNothingIsEncryptedToIt() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    var attacker = generator.generateKeyPair();
    update("sa", "UPDATE dbo.NHANVIEN SET PUBKEY = ? WHERE MANV = ?", spkiPem(attacker.getPublic()), lecturer.staff().manv());

    JsonNode me = lecturer.client().get("/api/auth/me").data();
    assertThat(me.get("publicKey").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
    // The server refuses to accept grades while the lecturer's key fails verification.
    String ciphertext = encrypt(attacker.getPublic(), "{\"diemthi\":\"10\"}");
    Response r = lecturer.client().put("/api/grades", Map.of("masv", lecturer.masv(), "mahp", "HP001", "diemthiEncrypted", ciphertext));
    assertThat(r.status()).isEqualTo(409);
  }

  @Test
  void salaryIsEncryptedToTheOwnersVerifiedKeyAndSigned() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    JsonNode target = admin.get("/api/employees/" + lecturer.staff().manv()).data();
    assertThat(target.get("publicKey").get("integrity").asString()).isEqualTo("VERIFIED");
    String ct = encrypt(lecturer.staff().encryptionKey().getPublic(), "25000000");
    assertThat(admin.put("/api/employees/" + lecturer.staff().manv() + "/salary", Map.of("luongEncrypted", ct)).status()).isEqualTo(200);
    JsonNode salary = lecturer.client().get("/api/auth/me").data().get("salary");
    assertThat(salary.get("integrity").asString()).isEqualTo("VERIFIED");

    // Wrong-length ciphertext (not produced for this key) is refused.
    assertThat(admin.put("/api/employees/" + lecturer.staff().manv() + "/salary", Map.of("luongEncrypted", "AAAA")).status()).isEqualTo(400);
    // A DBA swapping the ciphertext breaks verification.
    update("sa", "UPDATE dbo.NHANVIEN SET LUONG = ? WHERE MANV = ?",
        java.util.Base64.getDecoder().decode(encrypt(lecturer.staff().encryptionKey().getPublic(), "99000000")), lecturer.staff().manv());
    assertThat(lecturer.client().get("/api/auth/me").data().get("salary").get("integrity").asString()).isEqualTo("INVALID_SIGNATURE");
  }

  @Test
  void ledgerHistoryRecordsDirectChangesToGrades() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP005", "5");
    update("sa", "UPDATE dbo.BANGDIEM SET UPDATED_BY = UPDATED_BY WHERE MASV = ? AND MAHP = 'HP005'", lecturer.masv());
    List<List<Object>> history = query("sa",
        "SELECT ledger_operation_type_desc FROM dbo.BANGDIEM_Ledger WHERE MASV = ? AND MAHP = 'HP005' ORDER BY ledger_transaction_id, ledger_sequence_number",
        lecturer.masv());
    assertThat(history.stream().map(r -> r.get(0)).toList()).containsExactlyInAnyOrder("INSERT", "DELETE", "INSERT");
  }
}
