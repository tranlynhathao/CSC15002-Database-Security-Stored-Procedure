package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.audit.AuditService;
import com.lab3.dbsecurity.audit.AuditService.Outcome;
import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.exception.ApiException;
import com.lab3.dbsecurity.repository.AuthRepository;
import com.lab3.dbsecurity.repository.AuthRepository.Credential;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import com.lab3.dbsecurity.security.LoginThrottle;
import com.lab3.dbsecurity.security.PasswordService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;
import org.springframework.stereotype.Service;

/**
 * Password authentication.
 *
 * <p>Every failure (unknown name, wrong password, disabled account, malformed stored credential)
 * returns the same 401 response, and every path performs exactly one Argon2id verification so
 * the response time does not reveal whether the account exists. The reason is kept in the audit
 * trail, not in the response.
 */
@Service
public class AuthService {

  public static final String GENERIC_FAILURE = "Invalid username or password.";
  static final String THROTTLED = "Too many sign-in attempts. Please try again later.";

  private final AuthRepository authRepository;
  private final PasswordService passwords;
  private final LoginThrottle throttle;
  private final AuditService audit;

  public AuthService(AuthRepository authRepository, PasswordService passwords, LoginThrottle throttle, AuditService audit) {
    this.authRepository = authRepository;
    this.passwords = passwords;
    this.throttle = throttle;
    this.audit = audit;
  }

  public AuthenticatedEmployee login(Requests.Login request, String clientAddress) {
    String username = request.tendn().trim();
    String password = request.password();

    Optional<Duration> blocked = throttle.blockedFor(username, clientAddress);
    if (blocked.isPresent()) {
      audit.record(null, "AUTH.LOGIN", "USERNAME", usernameFingerprint(username), Outcome.DENIED, "throttled");
      throw ApiException.tooManyRequests(THROTTLED, blocked.get());
    }

    Optional<Credential> credential = authRepository.findCredential(username);
    String failureReason = null;
    if (credential.isEmpty()) {
      passwords.equalizeTiming(password);
      failureReason = "unknown_user";
    } else {
      Credential c = credential.get();
      boolean passwordOk;
      if (c.passwordHash() != null) {
        passwordOk = passwords.verify(password, c.passwordHash());
      } else if (c.legacySha1() != null) {
        passwords.equalizeTiming(password);
        passwordOk = passwords.verifyLegacySha1(password, c.legacySha1());
        if (passwordOk) {
          // The user proved knowledge of the plaintext; replace the legacy digest.
          authRepository.upgradeLegacyPassword(c.manv(), c.legacySha1(), passwords.hash(password), RequestIdFilter.current());
        }
      } else {
        passwords.equalizeTiming(password);
        passwordOk = false;
      }
      if (!passwordOk) {
        failureReason = "bad_password";
      } else if (!c.active()) {
        failureReason = "inactive";
      }
    }

    if (failureReason != null) {
      throttle.recordFailure(username, clientAddress);
      String actor = credential.map(Credential::manv).orElse(null);
      String target = actor != null ? actor : usernameFingerprint(username);
      audit.record(actor, "AUTH.LOGIN", actor != null ? "EMPLOYEE" : "USERNAME", target, Outcome.FAILURE, failureReason);
      throw ApiException.unauthorized(GENERIC_FAILURE);
    }

    Credential c = credential.get();
    throttle.recordSuccess(username);
    audit.record(c.manv(), "AUTH.LOGIN", "EMPLOYEE", c.manv(), Outcome.SUCCESS, null);
    return new AuthenticatedEmployee(c.manv(), username, AuthenticatedEmployee.Role.valueOf(c.role()));
  }

  public void changePassword(AuthenticatedEmployee actor, Requests.ChangePassword request, String clientAddress) {
    Optional<Duration> blocked = throttle.blockedFor(actor.tendn(), clientAddress);
    if (blocked.isPresent()) {
      throw ApiException.tooManyRequests(THROTTLED, blocked.get());
    }
    Credential c = authRepository.findCredential(actor.tendn()).orElseThrow(() -> ApiException.unauthorized("You are not signed in."));
    boolean ok =
        c.passwordHash() != null
            ? passwords.verify(request.currentPassword(), c.passwordHash())
            : passwords.verifyLegacySha1(request.currentPassword(), c.legacySha1());
    if (!ok) {
      throttle.recordFailure(actor.tendn(), clientAddress);
      audit.record(actor.manv(), "AUTH.PASSWORD_CHANGE", "EMPLOYEE", actor.manv(), Outcome.FAILURE, "bad_current_password");
      throw ApiException.badRequest("Current password is incorrect.");
    }
    passwords.validateNewPassword(request.newPassword(), actor.tendn());
    authRepository.changePassword(actor.manv(), passwords.hash(request.newPassword()), RequestIdFilter.current());
  }

  /**
   * Unknown usernames are recorded as a short SHA-256 fingerprint: enough to correlate repeated
   * attempts, without storing what may be a password typed into the username field.
   */
  static String usernameFingerprint(String username) {
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(username.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8));
      return "sha256:" + HexFormat.of().formatHex(digest, 0, 8);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
