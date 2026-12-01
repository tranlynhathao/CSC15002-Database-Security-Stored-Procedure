package com.lab3.dbsecurity.dto;

import com.lab3.dbsecurity.integrity.IntegrityStatus;
import java.time.LocalDateTime;

/** Response bodies. They never contain password hashes, signatures' private material or SQL details. */
public final class Views {

  private Views() {}

  /** A signed value returned to the browser together with the server's verification result. */
  public record SignedValue(String value, int version, IntegrityStatus integrity) {}

  /** The signed-in employee. */
  public record Me(
      String manv, String hoten, String email, String tendn, String role, SignedValue salary, SignedValue publicKey) {}

  /** Administrator's employee directory row: no ciphertext, no key material. */
  public record EmployeeSummary(
      String manv,
      String hoten,
      String email,
      String tendn,
      String role,
      boolean active,
      boolean hasPublicKey,
      boolean hasSalary,
      boolean passwordMigrationPending) {}

  /** Administrator's view of one employee: the verified public key needed to encrypt a salary. */
  public record EmployeeForAdmin(
      String manv, String hoten, String email, String tendn, String role, boolean active, int salaryVersion,
      SignedValue publicKey) {}

  public record Grade(
      String masv,
      String mahp,
      String tenhp,
      String diemthiEncrypted,
      int version,
      String updatedBy,
      LocalDateTime updatedAt,
      IntegrityStatus integrity) {}

  public record AuditEvent(
      long id,
      LocalDateTime eventTime,
      String actor,
      String action,
      String targetType,
      String targetId,
      String outcome,
      String requestId,
      String detail) {}
}
