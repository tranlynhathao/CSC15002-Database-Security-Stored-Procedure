package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.exception.ApiException;
import com.lab3.dbsecurity.integrity.IntegrityService;
import com.lab3.dbsecurity.integrity.IntegrityStatus;
import com.lab3.dbsecurity.repository.EmployeeRepository;
import com.lab3.dbsecurity.repository.EmployeeRepository.AdminRow;
import com.lab3.dbsecurity.repository.EmployeeRepository.SelfRow;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import com.lab3.dbsecurity.security.PasswordService;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

/**
 * Employee accounts, keys and salaries.
 *
 * <p>Authorization is enforced three times for administrative actions: the URL rule in
 * SecurityConfig, {@code @PreAuthorize} here, and the role check inside the stored procedure.
 *
 * <p>Key custody: each employee generates their own RSA key pair in their own browser and
 * registers only the public key. Administrators never generate or receive an employee's private
 * key (the coursework did: the creator's browser generated and downloaded it).
 */
@Service
public class EmployeeService {

  private final EmployeeRepository employees;
  private final PasswordService passwords;
  private final IntegrityService integrity;

  public EmployeeService(EmployeeRepository employees, PasswordService passwords, IntegrityService integrity) {
    this.employees = employees;
    this.passwords = passwords;
    this.integrity = integrity;
  }

  public Views.Me me(AuthenticatedEmployee actor) {
    SelfRow row = loadSelf(actor);
    return new Views.Me(
        row.manv(), row.hoten(), row.email(), row.tendn(), row.role(), salaryView(row), publicKeyView(row));
  }

  /** The signed-in employee's own public key, only if it verifies against the trusted key ring. */
  public String verifiedOwnPublicKey(AuthenticatedEmployee actor) {
    SelfRow row = loadSelf(actor);
    if (publicKeyStatus(row) != IntegrityStatus.VERIFIED) {
      throw ApiException.conflict("Your encryption key is missing or failed verification. Register a new key on the dashboard.");
    }
    return row.publicKey();
  }

  public Views.SignedValue registerOwnPublicKey(AuthenticatedEmployee actor, Requests.PublicKey request) {
    String canonical = RsaPublicKeys.canonicalize(request.publicKeyPem());
    SelfRow row = loadSelf(actor);
    String key = IntegrityService.pubkeyKey(actor.manv());
    int next = integrity.nextVersion(key, row.publicKeyVersion(), actor.manv());
    IntegrityService.Signed signed = integrity.signPublicKey(actor.manv(), next, canonical);
    employees.setPublicKey(
        actor.manv(), canonical, row.publicKeyVersion(), next, signed.kid(), signed.signature(), RequestIdFilter.current());
    integrity.checkpoint(key, next);
    return new Views.SignedValue(canonical, next, IntegrityStatus.VERIFIED);
  }

  @PreAuthorize("hasRole('ADMIN')")
  public List<Views.EmployeeSummary> list(AuthenticatedEmployee actor) {
    return employees.list(actor.manv());
  }

  @PreAuthorize("hasRole('ADMIN')")
  public Views.EmployeeForAdmin get(AuthenticatedEmployee actor, String manv) {
    AdminRow row = employees.findForAdmin(actor.manv(), normalize(manv))
        .orElseThrow(() -> ApiException.notFound("Employee does not exist."));
    IntegrityStatus status =
        row.publicKey() == null
            ? IntegrityStatus.UNSIGNED
            : integrity.verifyPublicKey(row.manv(), row.publicKeyVersion(), row.publicKey(), row.publicKeyKid(), row.publicKeySig());
    return new Views.EmployeeForAdmin(
        row.manv(), row.hoten(), row.email(), row.tendn(), row.role(), row.active(), row.salaryVersion(),
        new Views.SignedValue(row.publicKey(), row.publicKeyVersion(), status));
  }

  @PreAuthorize("hasRole('ADMIN')")
  public void create(AuthenticatedEmployee actor, Requests.CreateEmployee request) {
    passwords.validateNewPassword(request.initialPassword(), request.tendn());
    employees.create(
        actor.manv(), normalize(request.manv()), request.hoten().trim(), request.email().trim(), request.tendn().trim(),
        request.role(), passwords.hash(request.initialPassword()), RequestIdFilter.current());
  }

  /**
   * Stores a salary that the administrator's browser encrypted to the target employee's verified
   * public key. The ciphertext length must match that key, which rejects ciphertext produced for a
   * different key.
   */
  @PreAuthorize("hasRole('ADMIN')")
  public void setSalary(AuthenticatedEmployee actor, String manv, Requests.Salary request) {
    Views.EmployeeForAdmin target = get(actor, manv);
    if (target.publicKey().integrity() != IntegrityStatus.VERIFIED) {
      throw ApiException.conflict("The employee's encryption key is missing or failed verification.");
    }
    byte[] ciphertext = decodeCiphertext(request.luongEncrypted(), RsaPublicKeys.ciphertextLength(target.publicKey().value()));
    String key = IntegrityService.salaryKey(target.manv());
    int next = integrity.nextVersion(key, target.salaryVersion(), actor.manv());
    IntegrityService.Signed signed = integrity.signSalary(target.manv(), next, actor.manv(), ciphertext);
    employees.setSalary(
        actor.manv(), target.manv(), ciphertext, target.salaryVersion(), next, signed.kid(), signed.signature(),
        RequestIdFilter.current());
    integrity.checkpoint(key, next);
  }

  private SelfRow loadSelf(AuthenticatedEmployee actor) {
    return employees.findSelf(actor.manv()).orElseThrow(() -> ApiException.unauthorized("You are not signed in."));
  }

  private IntegrityStatus publicKeyStatus(SelfRow row) {
    if (row.publicKey() == null) {
      return IntegrityStatus.UNSIGNED;
    }
    return integrity.verifyPublicKey(row.manv(), row.publicKeyVersion(), row.publicKey(), row.publicKeyKid(), row.publicKeySig());
  }

  private Views.SignedValue publicKeyView(SelfRow row) {
    return new Views.SignedValue(row.publicKey(), row.publicKeyVersion(), publicKeyStatus(row));
  }

  private Views.SignedValue salaryView(SelfRow row) {
    IntegrityStatus status =
        integrity.verifySalary(row.manv(), row.salaryVersion(), row.salarySetBy(), row.salary(), row.salaryKid(), row.salarySig());
    String value = row.salary() == null ? null : Base64.getEncoder().encodeToString(row.salary());
    return new Views.SignedValue(value, row.salaryVersion(), status);
  }

  static byte[] decodeCiphertext(String base64, int expectedLength) {
    byte[] bytes;
    try {
      bytes = Base64.getDecoder().decode(base64.trim());
    } catch (IllegalArgumentException e) {
      throw ApiException.badRequest("Ciphertext is not valid base64.");
    }
    if (bytes.length != expectedLength) {
      throw ApiException.badRequest("Ciphertext does not match the registered encryption key.");
    }
    return bytes;
  }

  static String normalize(String code) {
    return code.trim().toUpperCase(Locale.ROOT);
  }
}
