package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Audit trail (application table and SQL Server Audit) and TLS between the application and SQL Server. */
class AuditAndTransportIT extends AbstractSqlServerIT {

  @Test
  void sensitiveChangesAreAuditedWithTheSessionActorAndRequestId() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    Response saved = saveGrade(lecturer, "HP001", "8.5");
    String requestId = saved.raw().getHeader("X-Request-ID");
    List<List<Object>> rows = query("sa",
        "SELECT ACTOR_MANV, OUTCOME, DETAIL FROM dbo.AUDIT_LOG WHERE ACTION = 'GRADE.UPSERT' AND REQUEST_ID = ?", requestId);
    assertThat(rows).hasSize(1);
    assertThat(rows.get(0).get(0)).isEqualTo(lecturer.staff().manv());
    assertThat(rows.get(0).get(1)).isEqualTo("SUCCESS");
    assertThat((String) rows.get(0).get(2)).startsWith("version=1;ct_sha256=").doesNotContain("8.5");
  }

  @Test
  void deniedOperationsAreAuditedToo() throws Exception {
    Lecturer owner = lecturerWithStudent();
    Lecturer other = lecturerWithStudent();
    Response denied = other.client().put("/api/classes/" + owner.malop(), Map.of("malop", owner.malop(), "tenlop", "hijack"));
    assertThat(denied.status()).isEqualTo(403);
    assertThat(query("sa", "SELECT OUTCOME FROM dbo.AUDIT_LOG WHERE ACTION = 'CLASS.UPDATE' AND REQUEST_ID = ?",
        denied.raw().getHeader("X-Request-ID")).get(0).get(0)).isEqualTo("DENIED");
    Response failed = new Client().post("/api/auth/login", new Login(other.staff().username(), "not the password"));
    assertThat(query("sa", "SELECT ACTOR_MANV, OUTCOME, DETAIL FROM dbo.AUDIT_LOG WHERE ACTION = 'AUTH.LOGIN' AND REQUEST_ID = ?",
        failed.raw().getHeader("X-Request-ID")).get(0)).containsExactly(other.staff().manv(), "FAILURE", "bad_password");
  }

  @Test
  void administratorCanReadTheAuditLogThroughTheApi() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    Response r = admin.get("/api/audit?top=20");
    assertThat(r.status()).isEqualTo(200);
    assertThat(r.data().size()).isGreaterThan(0);
  }

  @Test
  void sqlServerAuditRecordsDirectDbaChangesOutsideTheApplication() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    saveGrade(lecturer, "HP002", "5");
    update("sa", "UPDATE dbo.BANGDIEM SET UPDATED_BY = UPDATED_BY WHERE MASV = ? AND MAHP = 'HP002'", lecturer.masv());
    Thread.sleep(2_500); // QUEUE_DELAY = 1000 ms
    List<List<Object>> events = query("sa",
        "SELECT server_principal_name, action_id, statement FROM sys.fn_get_audit_file('/var/opt/mssql/audit/*.sqlaudit', DEFAULT, DEFAULT) "
            + "WHERE object_name = 'BANGDIEM' AND server_principal_name = 'sa' AND statement LIKE '%UPDATED_BY = UPDATED_BY%'");
    assertThat(events).isNotEmpty();
    assertThat(events.get(0).get(1).toString().trim()).isEqualTo("UP");
  }

  @Test
  void applicationConnectionIsEncrypted() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    admin.get("/api/health");
    List<List<Object>> sessions = query("sa",
        "SELECT c.encrypt_option, c.protocol_version FROM sys.dm_exec_connections c JOIN sys.dm_exec_sessions s ON s.session_id = c.session_id "
            + "WHERE s.login_name = 'dbsec_app'");
    assertThat(sessions).isNotEmpty();
    assertThat(sessions).allSatisfy(row -> assertThat(row.get(0)).isEqualTo("TRUE"));
  }

  @Test
  void certificateFromAnUntrustedCaOrForTheWrongHostIsRejected() {
    assertThatThrownBy(() -> DriverManager.getConnection(ENV.jdbcUrl(ENV.foreignTruststore, "localhost"), "dbsec_app", ENV.appPassword))
        .isInstanceOf(SQLException.class).hasMessageContaining("PKIX");
    assertThatThrownBy(() -> DriverManager.getConnection(ENV.jdbcUrl(ENV.truststore, "db.example.test"), "dbsec_app", ENV.appPassword))
        .isInstanceOf(SQLException.class);
  }

  @Test
  void serverConfigurationRestrictsTlsAndEveryTcpConnectionIsEncrypted() throws Exception {
    var result = ENV.exec("root", "grep -E '^tlsprotocols' /var/opt/mssql/mssql.conf");
    assertThat(result.getStdout().trim()).isEqualTo("tlsprotocols = 1.2");
    List<List<Object>> forced = query("sa", "SELECT COUNT(*) FROM sys.dm_exec_connections WHERE encrypt_option = 'FALSE' AND net_transport = 'TCP'");
    assertThat(forced.get(0).get(0)).isEqualTo(0);
  }
}
