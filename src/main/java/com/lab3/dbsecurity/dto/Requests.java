package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request bodies. None of them carries an actor id or a role for the caller: those come from the
 * server-side session. Passwords are plaintext over TLS and are hashed on the server.
 */
public final class Requests {

  private Requests() {}

  private static final String CODE = "^[A-Za-z0-9_-]+$";

  public record Login(
      @NotBlank(message = "Username is required.") @Size(max = 100, message = "Invalid username or password.")
          String tendn,
      @NotBlank(message = "Password is required.") @Size(max = 128, message = "Invalid username or password.")
          String password) {

    @Override
    public String toString() {
      return "Login[tendn=" + tendn + ", password=<redacted>]";
    }
  }

  public record ChangePassword(
      @NotBlank(message = "Current password is required.") @Size(max = 128) String currentPassword,
      @NotBlank(message = "New password is required.") @Size(max = 128) String newPassword) {

    @Override
    public String toString() {
      return "ChangePassword[<redacted>]";
    }
  }

  public record CreateEmployee(
      @NotBlank(message = "Employee ID is required.")
          @Size(max = 20, message = "Employee ID must be at most 20 characters.")
          @Pattern(regexp = CODE, message = "Employee ID may contain only letters, numbers, hyphens, and underscores.")
          String manv,
      @NotBlank(message = "Full name is required.") @Size(max = 100, message = "Full name must be at most 100 characters.")
          String hoten,
      @NotBlank(message = "Email is required.") @Email(message = "Email format is invalid.") @Size(max = 100)
          String email,
      @NotBlank(message = "Username is required.")
          @Size(max = 100, message = "Username must be at most 100 characters.")
          @Pattern(regexp = "^\\S+$", message = "Username must not contain spaces.")
          String tendn,
      @NotBlank(message = "Role is required.") @Pattern(regexp = "^(ADMIN|STAFF)$", message = "Role must be ADMIN or STAFF.")
          String role,
      @NotBlank(message = "Initial password is required.") @Size(max = 128) String initialPassword) {

    @Override
    public String toString() {
      return "CreateEmployee[manv=" + manv + ", tendn=" + tendn + ", role=" + role + ", initialPassword=<redacted>]";
    }
  }

  /** An SPKI public key in PEM form, generated in the employee's own browser. */
  public record PublicKey(
      @NotBlank(message = "Public key is required.") @Size(max = 2000, message = "Public key is too long.")
          String publicKeyPem) {}

  /** Base64 RSA-OAEP ciphertext produced in the administrator's browser for the target employee. */
  public record Salary(
      @NotBlank(message = "Encrypted salary is required.") @Size(max = 1100, message = "Encrypted salary is too long.")
          String luongEncrypted) {}

  public record Grade(
      @NotBlank(message = "Student ID is required.") @Size(max = 20) @Pattern(regexp = CODE, message = "Student ID is invalid.")
          String masv,
      @NotBlank(message = "Course ID is required.") @Size(max = 20) @Pattern(regexp = CODE, message = "Course ID is invalid.")
          String mahp,
      @NotBlank(message = "Encrypted exam score is required.") @Size(max = 1100, message = "Encrypted exam score is too long.")
          String diemthiEncrypted) {}
}
