package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import java.sql.Types;
import java.util.Optional;
import org.springframework.stereotype.Repository;

@Repository
public class AuthRepository {

  /** Stored credential. The application never returns it to a client or writes it to a log. */
  public record Credential(String manv, String role, boolean active, String passwordHash, byte[] legacySha1) {
    @Override
    public String toString() {
      return "Credential[manv=" + manv + ", role=" + role + ", <redacted>]";
    }
  }

  private final Procedures procedures;

  public AuthRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public Optional<Credential> findCredential(String tendn) {
    return procedures.queryOne(
        "USP_AUTH_GET_CREDENTIAL",
        (rs, i) ->
            new Credential(
                rs.getString("MANV"),
                rs.getString("VAITRO"),
                rs.getBoolean("IS_ACTIVE"),
                rs.getString("PASSWORD_HASH"),
                rs.getBytes("LEGACY_SHA1")),
        p("TENDN", Types.NVARCHAR, tendn));
  }

  public void upgradeLegacyPassword(String manv, byte[] expectedLegacy, String argon2Hash, String requestId) {
    procedures.execute(
        "USP_AUTH_UPGRADE_LEGACY_PASSWORD",
        p("MANV", Types.VARCHAR, manv),
        p("EXPECTED_LEGACY", Types.VARBINARY, expectedLegacy),
        p("PASSWORD_HASH", Types.VARCHAR, argon2Hash),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void changePassword(String actor, String argon2Hash, String requestId) {
    procedures.execute(
        "USP_AUTH_CHANGE_PASSWORD",
        p("ACTOR", Types.VARCHAR, actor),
        p("PASSWORD_HASH", Types.VARCHAR, argon2Hash),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }
}
