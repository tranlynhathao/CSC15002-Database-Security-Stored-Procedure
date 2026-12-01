package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import com.lab3.dbsecurity.dto.Views;
import java.sql.Types;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Repository;

@Repository
public class EmployeeRepository {

  public record SelfRow(
      String manv, String hoten, String email, String tendn, String role,
      byte[] salary, int salaryVersion, String salaryKid, byte[] salarySig, String salarySetBy,
      String publicKey, int publicKeyVersion, String publicKeyKid, byte[] publicKeySig) {}

  public record AdminRow(
      String manv, String hoten, String email, String tendn, String role, boolean active, int salaryVersion,
      String publicKey, int publicKeyVersion, String publicKeyKid, byte[] publicKeySig) {}

  private final Procedures procedures;

  public EmployeeRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public void bootstrapAdmin(String manv, String hoten, String email, String tendn, String argon2Hash, String requestId) {
    procedures.execute(
        "USP_EMP_BOOTSTRAP_ADMIN",
        p("MANV", Types.VARCHAR, manv),
        p("HOTEN", Types.NVARCHAR, hoten),
        p("EMAIL", Types.VARCHAR, email),
        p("TENDN", Types.NVARCHAR, tendn),
        p("PASSWORD_HASH", Types.VARCHAR, argon2Hash),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void create(
      String actor, String manv, String hoten, String email, String tendn, String role, String argon2Hash, String requestId) {
    procedures.execute(
        "USP_EMP_CREATE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MANV", Types.VARCHAR, manv),
        p("HOTEN", Types.NVARCHAR, hoten),
        p("EMAIL", Types.VARCHAR, email),
        p("TENDN", Types.NVARCHAR, tendn),
        p("VAITRO", Types.VARCHAR, role),
        p("PASSWORD_HASH", Types.VARCHAR, argon2Hash),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public Optional<SelfRow> findSelf(String actor) {
    return procedures.queryOne(
        "USP_EMP_GET_SELF",
        (rs, i) ->
            new SelfRow(
                rs.getString("MANV"), rs.getString("HOTEN"), rs.getString("EMAIL"), rs.getString("TENDN"),
                rs.getString("VAITRO"),
                rs.getBytes("LUONG"), rs.getInt("LUONG_VERSION"), rs.getString("LUONG_KID"), rs.getBytes("LUONG_SIG"),
                rs.getString("LUONG_SET_BY"),
                rs.getString("PUBKEY"), rs.getInt("PUBKEY_VERSION"), rs.getString("PUBKEY_KID"), rs.getBytes("PUBKEY_SIG")),
        p("ACTOR", Types.VARCHAR, actor));
  }

  public Optional<AdminRow> findForAdmin(String actor, String manv) {
    return procedures.queryOne(
        "USP_EMP_GET_FOR_ADMIN",
        (rs, i) ->
            new AdminRow(
                rs.getString("MANV"), rs.getString("HOTEN"), rs.getString("EMAIL"), rs.getString("TENDN"),
                rs.getString("VAITRO"), rs.getBoolean("IS_ACTIVE"), rs.getInt("LUONG_VERSION"),
                rs.getString("PUBKEY"), rs.getInt("PUBKEY_VERSION"), rs.getString("PUBKEY_KID"), rs.getBytes("PUBKEY_SIG")),
        p("ACTOR", Types.VARCHAR, actor),
        p("MANV", Types.VARCHAR, manv));
  }

  public List<Views.EmployeeSummary> list(String actor) {
    return procedures.query(
        "USP_EMP_LIST",
        (rs, i) ->
            new Views.EmployeeSummary(
                rs.getString("MANV"), rs.getString("HOTEN"), rs.getString("EMAIL"), rs.getString("TENDN"),
                rs.getString("VAITRO"), rs.getBoolean("IS_ACTIVE"), rs.getBoolean("HAS_PUBKEY"),
                rs.getBoolean("HAS_SALARY"), rs.getBoolean("PASSWORD_MIGRATION_PENDING")),
        p("ACTOR", Types.VARCHAR, actor));
  }

  public void setPublicKey(
      String actor, String publicKeyPem, int expectedVersion, int newVersion, String kid, byte[] sig, String requestId) {
    procedures.execute(
        "USP_EMP_SET_PUBKEY",
        p("ACTOR", Types.VARCHAR, actor),
        p("PUBKEY", Types.VARCHAR, publicKeyPem),
        p("EXPECTED_VERSION", Types.INTEGER, expectedVersion),
        p("NEW_VERSION", Types.INTEGER, newVersion),
        p("KID", Types.VARCHAR, kid),
        p("SIG", Types.VARBINARY, sig),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void setSalary(
      String actor, String manv, byte[] ciphertext, int expectedVersion, int newVersion, String kid, byte[] sig,
      String requestId) {
    procedures.execute(
        "USP_EMP_SET_SALARY",
        p("ACTOR", Types.VARCHAR, actor),
        p("MANV", Types.VARCHAR, manv),
        p("LUONG", Types.VARBINARY, ciphertext),
        p("EXPECTED_VERSION", Types.INTEGER, expectedVersion),
        p("NEW_VERSION", Types.INTEGER, newVersion),
        p("KID", Types.VARCHAR, kid),
        p("SIG", Types.VARBINARY, sig),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }
}
