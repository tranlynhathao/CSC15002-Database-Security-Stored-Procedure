package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** F6 database layer: the runtime principal can execute approved procedures and nothing else. */
class DatabasePermissionsIT extends AbstractSqlServerIT {

  /** Runs a statement as the runtime principal; returns the SQL Server error number, or null on success. */
  private static Integer asApp(String sql) {
    try (Connection c = ENV.connect("dbsec_app"); Statement st = c.createStatement()) {
      st.execute(sql);
      return null;
    } catch (SQLException e) {
      return e.getErrorCode();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"NHANVIEN", "SINHVIEN", "LOP", "HOCPHAN", "BANGDIEM", "AUDIT_LOG", "BANGDIEM_HISTORY"})
  void runtimePrincipalCannotReadTablesDirectly(String table) {
    assertThat(asApp("SELECT TOP 1 * FROM dbo." + table)).isEqualTo(229); // permission denied
  }

  @Test
  void runtimePrincipalCannotWriteTablesDirectly() {
    assertThat(asApp("UPDATE dbo.BANGDIEM SET VERSION = VERSION")).isEqualTo(229);
    // On the append-only ledger table the ledger check (37359) can fire before the permission check (229); both deny.
    assertThat(asApp("DELETE FROM dbo.AUDIT_LOG")).isIn(229, 37359);
    assertThat(asApp("INSERT INTO dbo.HOCPHAN (MAHP, TENHP) VALUES ('X1', N'x')")).isEqualTo(229);
    assertThat(asApp("UPDATE dbo.NHANVIEN SET VAITRO = 'ADMIN'")).isEqualTo(229);
  }

  @Test
  void runtimePrincipalCannotChangeSchemaOrPermissions() {
    assertThat(asApp("CREATE TABLE dbo.T_PROBE (x INT)")).isEqualTo(262);
    assertThat(asApp("ALTER TABLE dbo.NHANVIEN ADD X INT")).isNotNull();
    assertThat(asApp("CREATE PROCEDURE dbo.P_PROBE AS SELECT 1")).isNotNull();
    assertThat(asApp("ALTER ROLE db_owner ADD MEMBER dbsec_app")).isNotNull();
    assertThat(asApp("DROP PROCEDURE dbo.USP_GRADE_UPSERT")).isNotNull();
  }

  @Test
  void runtimePrincipalCannotGrantItselfTableAccess() throws Exception {
    // SQL Server answers a self-grant with a low-severity message rather than an exception, so the
    // property that matters is checked directly: no permission was recorded and access is still denied.
    try (Connection c = ENV.connect("dbsec_app"); Statement st = c.createStatement()) {
      st.execute("GRANT SELECT ON dbo.NHANVIEN TO dbsec_app");
      System.out.println("self-grant response: " + (st.getWarnings() == null ? "no warning" : st.getWarnings().getMessage()));
    } catch (SQLException e) {
      System.out.println("self-grant response: error " + e.getErrorCode() + " " + e.getMessage());
    }
    assertThat(query("sa",
        "SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id IN (USER_ID('dbsec_app'), DATABASE_PRINCIPAL_ID('app_runtime')) "
            + "AND state IN ('G','W') AND permission_name <> 'EXECUTE' AND permission_name <> 'CONNECT'").get(0).get(0)).isEqualTo(0);
    assertThat(query("dbsec_app", "SELECT HAS_PERMS_BY_NAME('dbo.NHANVIEN', 'OBJECT', 'SELECT')").get(0).get(0)).isEqualTo(0);
    assertThat(asApp("SELECT TOP 1 * FROM dbo.NHANVIEN")).isEqualTo(229);
  }

  @Test
  void runtimePrincipalCannotCallInternalHelpersOrReadDefinitions() throws Exception {
    assertThat(asApp("EXEC dbo.USP__AUDIT NULL, 'GRADE.UPSERT', 'GRADE', N'forged', 'SUCCESS', NULL, NULL")).isEqualTo(229);
    try (Connection c = ENV.connect("dbsec_app"); Statement st = c.createStatement()) {
      var rs = st.executeQuery("SELECT OBJECT_DEFINITION(OBJECT_ID('dbo.USP_GRADE_UPSERT'))");
      rs.next();
      assertThat(rs.getString(1)).isNull(); // VIEW DEFINITION denied
    }
  }

  @Test
  void applicationAssertedAuditEventsCannotImitateDataChanges() {
    assertThat(asApp("EXEC dbo.USP_AUDIT_WRITE 'NV1', 'GRADE.UPSERT', 'GRADE', N'SV1/HP1', 'SUCCESS', NULL, NULL")).isEqualTo(50400);
  }

  @Test
  void approvedProcedureExecutionSucceeds() throws Exception {
    try (Connection c = ENV.connect("dbsec_app"); Statement st = c.createStatement()) {
      var rs = st.executeQuery("EXEC dbo.USP_COURSE_LIST");
      int count = 0;
      while (rs.next()) {
        count++;
      }
      assertThat(count).isGreaterThanOrEqualTo(5);
    }
  }

  @Test
  void procedureLevelRoleCheckHoldsEvenIfTheApplicationLayerIsBypassed() throws Exception {
    Lecturer lecturer = lecturerWithStudent();
    Integer error = asApp("EXEC dbo.USP_EMP_CREATE '" + lecturer.staff().manv() + "', 'NVBYPASS', N'x', 'x@example.test', N'bypass', 'ADMIN', "
        + "'$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'it'");
    assertThat(error).isEqualTo(50403);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.NHANVIEN WHERE MANV = 'NVBYPASS'").get(0).get(0)).isEqualTo(0);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.AUDIT_LOG WHERE ACTION = 'EMPLOYEE.CREATE' AND OUTCOME = 'DENIED' AND ACTOR_MANV = ?",
        lecturer.staff().manv()).get(0).get(0)).isEqualTo(1);
  }

  @Test
  void runtimePrincipalHasNoBroadRolesAndLimitedServerVisibility() throws Exception {
    List<Object> roles = query("dbsec_app",
        "SELECT IS_SRVROLEMEMBER('sysadmin'), IS_ROLEMEMBER('db_owner'), IS_ROLEMEMBER('db_datareader'), "
            + "IS_ROLEMEMBER('db_datawriter'), IS_ROLEMEMBER('db_ddladmin'), IS_ROLEMEMBER('app_runtime')").get(0);
    assertThat(roles).containsExactly(0, 0, 0, 0, 0, 1);
    List<List<Object>> databases = query("dbsec_app", "SELECT name FROM sys.databases ORDER BY name");
    assertThat(databases.stream().map(r -> r.get(0)).toList()).doesNotContain("msdb", "model");
  }

  @Test
  void onlyTheExpectedProceduresAreGranted() throws Exception {
    List<List<Object>> granted = query("sa",
        "SELECT o.name FROM sys.database_permissions p JOIN sys.objects o ON o.object_id = p.major_id "
            + "WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID('app_runtime') AND p.permission_name = 'EXECUTE' AND p.state = 'G' ORDER BY o.name");
    assertThat(granted).hasSize(25);
    assertThat(granted.stream().map(r -> (String) r.get(0))).allMatch(name -> name.startsWith("USP_") && !name.startsWith("USP__"));
  }

  @Test
  void auditLogIsAppendOnlyEvenForTheDatabaseOwner() {
    assertThatThrownBy(() -> update("dbsec_migrator", "UPDATE dbo.AUDIT_LOG SET OUTCOME = 'SUCCESS'"))
        .isInstanceOf(SQLException.class).hasMessageContaining("append only");
    assertThatThrownBy(() -> update("sa", "DELETE FROM dbo.AUDIT_LOG"))
        .isInstanceOf(SQLException.class).hasMessageContaining("append only");
  }

  @Test
  void migrationPrincipalIsSeparateFromTheRuntimePrincipal() throws Exception {
    assertThat(query("dbsec_migrator", "SELECT IS_ROLEMEMBER('db_owner'), IS_SRVROLEMEMBER('sysadmin')").get(0)).containsExactly(1, 0);
    assertThat(asApp("EXEC dbo.USP_HEALTH_PING")).isNull();
  }
}
