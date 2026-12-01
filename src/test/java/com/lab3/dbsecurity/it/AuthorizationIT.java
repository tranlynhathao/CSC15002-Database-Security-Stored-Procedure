package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** F3 (diagnostics), F6 (function- and object-level authorization), CSRF on real sessions. */
class AuthorizationIT extends AbstractSqlServerIT {

  @Test
  void anonymousCallersReachOnlyLoginAndHealth() throws Exception {
    Client anonymous = new Client();
    assertThat(anonymous.get("/api/classes").status()).isEqualTo(401);
    assertThat(anonymous.get("/api/employees").status()).isEqualTo(401);
    assertThat(anonymous.get("/api/grades?masv=SV1").status()).isEqualTo(401);
    assertThat(anonymous.get("/api/db-check").status()).isEqualTo(401);
    Response health = anonymous.get("/api/health");
    assertThat(health.status()).isEqualTo(200);
    assertThat(health.body()).isEqualTo("{\"status\":\"UP\"}");
  }

  @Test
  void databaseDiagnosticsAreNotExposedEvenToAdministrators() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    Response r = admin.get("/api/db-check");
    assertThat(r.status()).isEqualTo(404);
    assertThat(r.body()).doesNotContain("dbsec_app").doesNotContain("master").doesNotContain("QLSVNhom");
  }

  @Test
  void staffCannotCreateEmployeesOrReadTheDirectory() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    Client staff = lecturer.client();
    Response create = staff.post("/api/employees", Map.of(
        "manv", unique("NVX"), "hoten", "Escalation", "email", "x@example.test", "tendn", unique("esc"), "role", "ADMIN",
        "initialPassword", "an attacker chosen pw"));
    assertThat(create.status()).isEqualTo(403);
    assertThat(staff.get("/api/employees").status()).isEqualTo(403);
    assertThat(staff.get("/api/employees/ADM01").status()).isEqualTo(403);
    assertThat(staff.get("/api/audit").status()).isEqualTo(403);
    // /me returns only the caller's own record.
    assertThat(staff.get("/api/auth/me").data().get("manv").asString()).isEqualTo(lecturer.staff().manv());
  }

  @Test
  void administratorCanCreateEmployeesWithServerSideRoleChecks() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    Staff staff = createStaff(admin);
    assertThat(admin.get("/api/employees").body()).contains(staff.manv());
    // The directory exposes no ciphertext, key material or hashes.
    assertThat(admin.get("/api/employees").body()).doesNotContain("BEGIN PUBLIC KEY").doesNotContain("$argon2id$");
  }

  @Test
  void staffCannotReadOrModifyAnotherLecturersClassStudentsOrGrades() throws Exception {
    Lecturer owner = lecturerWithStudent();
    Lecturer other = lecturerWithStudent();
    Client intruder = other.client();

    assertThat(intruder.get("/api/classes/" + owner.malop() + "/students").status()).isEqualTo(403);
    assertThat(intruder.put("/api/classes/" + owner.malop(), Map.of("malop", owner.malop(), "tenlop", "taken over")).status()).isEqualTo(403);
    assertThat(intruder.call(org.springframework.http.HttpMethod.DELETE, "/api/classes/" + owner.malop(), null).status()).isEqualTo(403);
    assertThat(intruder.post("/api/classes/" + owner.malop() + "/students",
        Map.of("masv", unique("SV"), "hoten", "Injected", "malop", owner.malop(), "tendn", unique("inj"), "password", "student pass value")).status())
        .isEqualTo(403);
    assertThat(intruder.get("/api/grades?masv=" + owner.masv()).status()).isEqualTo(403);

    // Even with a ciphertext of the right length for the intruder's own key, the ownership check in the procedure blocks the write.
    String forged = encrypt(other.staff().encryptionKey().getPublic(), "{\"diemthi\":\"10\"}");
    Response write = intruder.put("/api/grades", Map.of("masv", owner.masv(), "mahp", "HP001", "diemthiEncrypted", forged));
    assertThat(write.status()).isEqualTo(403);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.BANGDIEM WHERE MASV = ?", owner.masv()).get(0).get(0)).isEqualTo(0);
  }

  @Test
  void requestBodiesCannotChooseTheActor() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    String malop = unique("L");
    // An extra "manv" field naming the administrator is ignored; the owner is the session's employee.
    lecturer.client().post("/api/classes", Map.of("malop", malop, "tenlop", "x", "manv", "ADM01"));
    assertThat(query("sa", "SELECT MANV FROM dbo.LOP WHERE MALOP = ?", malop).get(0).get(0)).isEqualTo(lecturer.staff().manv());
  }

  @Test
  void stateChangesWithoutTheCsrfTokenAreRejectedOnARealSession() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    // Same session cookie, no X-XSRF-TOKEN header: what a cross-site form or fetch would send.
    var session = admin.session();
    var result = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/classes")
            .session(session).contentType("application/json").content("{\"malop\":\"CSRF1\",\"tenlop\":\"x\"}"))
        .andReturn();
    assertThat(result.getResponse().getStatus()).isEqualTo(403);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.LOP WHERE MALOP = 'CSRF1'").get(0).get(0)).isEqualTo(0);
  }
}
