package com.lab3.dbsecurity.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.lab3.dbsecurity.exception.ApiException;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class PasswordServiceTest {

  private final PasswordService passwords = new PasswordService();

  @Test
  void hashesWithArgon2idOwaspBaselineParametersAndUniqueSalt() {
    String a = passwords.hash("correct horse battery");
    String b = passwords.hash("correct horse battery");
    assertThat(a).startsWith("$argon2id$v=19$m=19456,t=2,p=1$");
    assertThat(a).isNotEqualTo(b);
    assertThat(passwords.verify("correct horse battery", a)).isTrue();
    assertThat(passwords.verify("correct horse batterz", a)).isFalse();
  }

  @Test
  void onlyArgon2idHashesAreAccepted() {
    assertThat(passwords.verify("x", null)).isFalse();
    assertThat(passwords.verify("x", "$2a$10$abcdefghijklmnopqrstuv")).isFalse();
  }

  @Test
  void legacyDigestMatchesTheCourseworkFormatAndIsNotABearerCredential() {
    // Digest of the synthetic coursework seed password "nv001pass" from database/coursework-baseline/03_seed_data.sql.
    byte[] stored = HexFormat.of().parseHex("cbb66ff34abf4b0f76c8c8f64d2675c4d59ef2ce");
    assertThat(passwords.verifyLegacySha1("nv001pass", stored)).isTrue();
    // Presenting the stored digest itself as the password (the coursework pass-the-hash) fails.
    assertThat(passwords.verifyLegacySha1("cbb66ff34abf4b0f76c8c8f64d2675c4d59ef2ce", stored)).isFalse();
    assertThat(passwords.verifyLegacySha1("CBB66FF34ABF4B0F76C8C8F64D2675C4D59EF2CE", stored)).isFalse();
  }

  @Test
  void newPasswordPolicy() {
    assertThatThrownBy(() -> passwords.validateNewPassword("short", "user")).isInstanceOf(ApiException.class);
    assertThatThrownBy(() -> passwords.validateNewPassword("x".repeat(129), "user")).isInstanceOf(ApiException.class);
    assertThatThrownBy(() -> passwords.validateNewPassword("my-name-is-Alice-123", "alice")).isInstanceOf(ApiException.class);
    assertThatThrownBy(() -> passwords.validateNewPassword("aaaaaaaaaaaaaaaa", "user")).isInstanceOf(ApiException.class);
    passwords.validateNewPassword("tram ga lua sach 42", "user");
  }

  @Test
  void hashingCostIsMeasured() {
    long start = System.nanoTime();
    String hash = passwords.hash("measure the argon2id cost");
    long hashMs = (System.nanoTime() - start) / 1_000_000;
    start = System.nanoTime();
    passwords.verify("measure the argon2id cost", hash);
    long verifyMs = (System.nanoTime() - start) / 1_000_000;
    System.out.printf("argon2id m=19MiB t=2 p=1: hash=%d ms verify=%d ms%n", hashMs, verifyMs);
    assertThat(verifyMs).isLessThan(2_000);
  }
}
