package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * SQL Server ledger digests kept outside the database detect a whole-database rollback.
 *
 * <p>A digest is generated (as the migration identity), a backup is taken, more audit rows are
 * written and a second digest is generated. The live database verifies against both digests. A
 * copy restored from the backup, standing in for "the DBA restored an older database", fails
 * verification against the digest taken after the backup.
 */
class LedgerDigestIT extends AbstractSqlServerIT {

  private static final String BACKUP = "/var/opt/mssql/data/it-ledger.bak";
  private static final String COPY = "QLSVNhom_rollback";

  @AfterEach
  void dropCopy() throws Exception {
    update("sa", "IF DB_ID('" + COPY + "') IS NOT NULL DROP DATABASE " + COPY);
    ENV.exec("root", "rm -f " + BACKUP);
  }

  private static String digest() throws Exception {
    return (String) query("dbsec_migrator", "EXEC sys.sp_generate_database_ledger_digest").get(0).get(0);
  }

  private static void verify(String user, String database, String digestsJsonArray) throws SQLException {
    String url = ENV.jdbcUrl().replace("databaseName=QLSVNhom", "databaseName=" + database);
    String password = user.equals("sa") ? ENV.saPassword : ENV.migratorPassword;
    try (Connection c = DriverManager.getConnection(url, user, password); var st = c.prepareStatement("EXEC sys.sp_verify_database_ledger ?")) {
      st.setString(1, digestsJsonArray);
      st.execute();
    }
  }

  @Test
  void liveDatabaseVerifiesAndARestoredOlderCopyIsDetected() throws Exception {
    String d1 = digest();
    try (Connection c = ENV.connect("sa"); Statement st = c.createStatement()) {
      st.execute("BACKUP DATABASE QLSVNhom TO DISK = N'" + BACKUP + "' WITH INIT, COPY_ONLY, FORMAT");
    }
    try (Connection c = ENV.connect("dbsec_app"); Statement st = c.createStatement()) {
      st.execute("EXEC dbo.USP_AUDIT_WRITE NULL, 'AUTH.LEDGER_IT', 'TEST', N'after-backup', 'SUCCESS', 'ledger-it', NULL");
    }
    String d2 = digest();
    assertThat(d1).contains("\"block_id\"").contains("\"hash\"");

    // Live database: both stored digests verify.
    verify("dbsec_migrator", "QLSVNhom", "[" + d1 + "," + d2 + "]");

    // A copy restored from the earlier backup represents the database rolled back by an administrator.
    try (Connection c = ENV.connect("sa"); Statement st = c.createStatement()) {
      st.execute("RESTORE DATABASE " + COPY + " FROM DISK = N'" + BACKUP + "' WITH MOVE 'QLSVNhom' TO '/var/opt/mssql/data/" + COPY
          + ".mdf', MOVE 'QLSVNhom_log' TO '/var/opt/mssql/data/" + COPY + ".ldf', RECOVERY");
      st.execute("ALTER DATABASE " + COPY + " SET ALLOW_SNAPSHOT_ISOLATION ON");
    }
    // It is consistent with the digest taken before the backup ...
    verify("sa", COPY, "[" + d1.replace("\"QLSVNhom\"", "\"" + COPY + "\"") + "]");
    // ... but not with the digest stored after it.
    assertThatThrownBy(() -> verify("sa", COPY, "[" + d2.replace("\"QLSVNhom\"", "\"" + COPY + "\"") + "]"))
        .isInstanceOf(SQLException.class)
        .satisfies(e -> assertThat(((SQLException) e).getErrorCode()).isIn(37368, 37392))
        .hasMessageContaining("does not match");
  }

  /**
   * Observed on SQL Server 2022 CU20: the runtime principal can generate a digest (it returns only
   * the latest block hash, no table data), but it cannot read ledger history or verify the ledger.
   */
  @Test
  void runtimePrincipalCannotReadLedgerHistoryOrVerify() throws Exception {
    assertThat(query("dbsec_app", "EXEC sys.sp_generate_database_ledger_digest").get(0).get(0).toString()).contains("\"hash\"");
    assertThatThrownBy(() -> query("dbsec_app", "SELECT TOP 1 * FROM dbo.BANGDIEM_Ledger"))
        .isInstanceOf(SQLException.class).satisfies(e -> assertThat(((SQLException) e).getErrorCode()).isEqualTo(229));
    assertThatThrownBy(() -> query("dbsec_app", "EXEC sys.sp_verify_database_ledger N'[]'"))
        .isInstanceOf(SQLException.class).satisfies(e -> assertThat(((SQLException) e).getErrorCode()).isEqualTo(262));
  }
}
