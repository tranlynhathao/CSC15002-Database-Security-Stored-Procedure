package com.lab3.dbsecurity.security;

import com.lab3.dbsecurity.exception.ApiException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Server-side password storage.
 *
 * <p>Argon2id with the OWASP Password Storage Cheat Sheet baseline (m = 19 MiB, t = 2, p = 1,
 * 16-byte random salt, 32-byte tag). The encoded hash embeds the parameters and salt, so the
 * parameters can be raised later without breaking existing hashes.
 *
 * <p>The coursework stored an unsalted SHA-1 of the UTF-16LE password that the browser computed,
 * and accepted that digest as the credential. Those digests cannot be converted to Argon2id
 * (re-hashing the digest would keep the digest a bearer credential). They are verified here, on
 * the server, only against a plaintext password the user types, and replaced by Argon2id after a
 * successful sign-in.
 */
@Component
public class PasswordService {

  public static final int MIN_LENGTH = 12;
  public static final int MAX_LENGTH = 128;

  private final Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2);
  private final String dummyHash;

  public PasswordService() {
    byte[] random = new byte[24];
    new SecureRandom().nextBytes(random);
    this.dummyHash = encoder.encode(HexFormat.of().formatHex(random));
  }

  public String hash(String rawPassword) {
    return encoder.encode(rawPassword);
  }

  public boolean verify(String rawPassword, String encodedHash) {
    return encodedHash != null && encodedHash.startsWith("$argon2id$") && encoder.matches(rawPassword, encodedHash);
  }

  /**
   * Performs one Argon2id verification whose result is discarded, so unknown usernames and
   * legacy accounts cost the same server time as a normal account.
   */
  public void equalizeTiming(String rawPassword) {
    encoder.matches(rawPassword, dummyHash);
  }

  public boolean verifyLegacySha1(String rawPassword, byte[] legacyDigest) {
    if (legacyDigest == null || legacyDigest.length != 20) {
      return false;
    }
    return MessageDigest.isEqual(legacySha1(rawPassword), legacyDigest);
  }

  /** The coursework digest: SHA-1 over the UTF-16LE bytes (SQL Server HASHBYTES on NVARCHAR). */
  public static byte[] legacySha1(String rawPassword) {
    try {
      return MessageDigest.getInstance("SHA-1").digest(rawPassword.getBytes(StandardCharsets.UTF_16LE));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Policy for new passwords (ASVS 5.0 V6.2): length-based, no composition rules. */
  public void validateNewPassword(String rawPassword, String username) {
    if (rawPassword == null || rawPassword.length() < MIN_LENGTH) {
      throw ApiException.badRequest("Password must be at least " + MIN_LENGTH + " characters.");
    }
    if (rawPassword.length() > MAX_LENGTH) {
      throw ApiException.badRequest("Password must be at most " + MAX_LENGTH + " characters.");
    }
    if (username != null
        && !username.isBlank()
        && rawPassword.toLowerCase(Locale.ROOT).contains(username.trim().toLowerCase(Locale.ROOT))) {
      throw ApiException.badRequest("Password must not contain the username.");
    }
    if (rawPassword.chars().distinct().count() < 4) {
      throw ApiException.badRequest("Password is too repetitive.");
    }
  }
}
