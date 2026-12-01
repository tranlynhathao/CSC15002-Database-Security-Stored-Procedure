package com.lab3.dbsecurity.it;

import static org.assertj.core.api.Assertions.assertThat;

import com.lab3.dbsecurity.security.PasswordService;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/** F2 (enumeration), F4 (throttling), F5 (password storage and migration), session handling. */
@ExtendWith(OutputCaptureExtension.class)
class AuthenticationIT extends AbstractSqlServerIT {

  @Test
  void validLoginSucceedsAndRotatesTheSession() throws Exception {
    Client client = new Client();
    client.get("/login.html");
    String before = client.sessionId();
    Response r = client.post("/api/auth/login", new Login(ADMIN_USER, ENV.adminPassword));
    assertThat(r.status()).isEqualTo(200);
    assertThat(r.data().get("role").asString()).isEqualTo("ADMIN");
    assertThat(client.sessionId()).isNotEqualTo(before);
    assertThat(client.get("/api/auth/me").status()).isEqualTo(200);
  }

  @Test
  void unknownUserAndWrongPasswordAreIndistinguishable() throws Exception {
    Response unknown = new Client().post("/api/auth/login", new Login(unique("ghost"), "whatever-password"));
    Response wrong = new Client().post("/api/auth/login", new Login(ADMIN_USER, "wrong password value"));
    assertThat(unknown.status()).isEqualTo(401).isEqualTo(wrong.status());
    // Byte-for-byte identical responses.
    assertThat(unknown.body()).isEqualTo(wrong.body());
    assertThat(unknown.message()).isEqualTo("Invalid username or password.");
  }

  @Test
  void unknownUserAndWrongPasswordTakeComparableTime() throws Exception {
    // Coarse check of a structural property: both paths run exactly one Argon2id verification.
    // Without it, the unknown-user path would be about 100x faster. Warm-up rounds are discarded and
    // the order alternates so JIT compilation and caching do not favour one path.
    // Real accounts, rotated so that none reaches the throttle limit (5): a throttled attempt returns
    // 429 without hashing and would make the comparison meaningless.
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    String[] existing = {createStaff(admin).username(), createStaff(admin).username(), createStaff(admin).username()};
    int[] attempt = {0};
    java.util.function.Supplier<String> nextExisting = () -> existing[attempt[0]++ % existing.length];
    for (int i = 0; i < 2; i++) {
      new Client().post("/api/auth/login", new Login(unique("warm"), "whatever-password"));
      assertThat(new Client().post("/api/auth/login", new Login(nextExisting.get(), "whatever-password")).status()).isEqualTo(401);
    }
    long unknown = 0;
    long wrong = 0;
    for (int i = 0; i < 6; i++) {
      boolean unknownFirst = i % 2 == 0;
      for (int pass = 0; pass < 2; pass++) {
        boolean measureUnknown = (pass == 0) == unknownFirst;
        long t0 = System.nanoTime();
        Response r = new Client().post("/api/auth/login", new Login(measureUnknown ? unique("ghost") : nextExisting.get(), "whatever-password"));
        long elapsed = System.nanoTime() - t0;
        assertThat(r.status()).isEqualTo(401); // never 429: both paths must have done the full verification
        if (measureUnknown) {
          unknown += elapsed;
        } else {
          wrong += elapsed;
        }
      }
    }
    double ratio = (double) Math.max(unknown, wrong) / Math.min(unknown, wrong);
    System.out.printf("login timing unknown=%d ms, existing-name=%d ms, ratio=%.2f%n", unknown / 6_000_000, wrong / 6_000_000, ratio);
    assertThat(ratio).isLessThan(3.0);
  }

  @Test
  void repeatedFailuresAreThrottledWithoutRevealingAccountExistence() throws Exception {
    String victim = unique("victim");
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    admin.post("/api/employees", java.util.Map.of(
        "manv", unique("NV"), "hoten", "Victim", "email", "victim@example.test", "tendn", victim, "role", "STAFF",
        "initialPassword", "the correct password"));
    String ghost = unique("ghost");

    for (int i = 0; i < 5; i++) {
      assertThat(new Client().post("/api/auth/login", new Login(victim, "wrong password " + i)).status()).isEqualTo(401);
      assertThat(new Client().post("/api/auth/login", new Login(ghost, "wrong password " + i)).status()).isEqualTo(401);
    }
    Response blockedExisting = new Client().post("/api/auth/login", new Login(victim, "the correct password"));
    Response blockedGhost = new Client().post("/api/auth/login", new Login(ghost, "anything"));
    assertThat(blockedExisting.status()).isEqualTo(429);
    assertThat(blockedExisting.raw().getHeader("Retry-After")).isNotBlank();
    // The correct password does not get through while blocked, and the response is the same as for a non-existent name.
    assertThat(blockedExisting.body()).isEqualTo(blockedGhost.body());
    assertThat(blockedGhost.status()).isEqualTo(429);
    // Other accounts are unaffected.
    assertThat(new Client().post("/api/auth/login", new Login(ADMIN_USER, ENV.adminPassword)).status()).isEqualTo(200);
  }

  @Test
  void storedPasswordsAreArgon2idAndNeverReturned() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    assertThat(admin.get("/api/employees").body()).doesNotContain("argon2").doesNotContainIgnoringCase("password_hash");
    List<List<Object>> rows = query("sa", "SELECT PASSWORD_HASH, LEGACY_SHA1 FROM dbo.NHANVIEN WHERE TENDN = ?", ADMIN_USER);
    assertThat((String) rows.get(0).get(0)).startsWith("$argon2id$v=19$m=19456,t=2,p=1$");
    assertThat(rows.get(0).get(1)).isNull();
  }

  @Test
  void legacySha1AccountMigratesOnlyWithThePlaintextPassword() throws Exception {
    String manv = unique("NVL");
    String username = unique("legacy");
    byte[] digest = PasswordService.legacySha1("legacy plaintext pw");
    // An account migrated from the coursework database: only the old SHA-1 digest is known.
    update("dbsec_migrator",
        "INSERT INTO dbo.NHANVIEN (MANV, HOTEN, TENDN, VAITRO, LEGACY_SHA1) VALUES (?, N'Legacy User', ?, 'STAFF', ?)",
        manv, username, digest);

    // The coursework pass-the-hash: presenting the stored digest as the credential fails.
    Response passTheHash = new Client().post("/api/auth/login", new Login(username, HexFormat.of().formatHex(digest)));
    assertThat(passTheHash.status()).isEqualTo(401);

    Response migrated = new Client().post("/api/auth/login", new Login(username, "legacy plaintext pw"));
    assertThat(migrated.status()).isEqualTo(200);
    List<Object> row = query("sa", "SELECT PASSWORD_HASH, LEGACY_SHA1 FROM dbo.NHANVIEN WHERE MANV = ?", manv).get(0);
    assertThat((String) row.get(0)).startsWith("$argon2id$");
    assertThat(row.get(1)).isNull();
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.AUDIT_LOG WHERE ACTION = 'AUTH.PASSWORD_MIGRATED' AND ACTOR_MANV = ?", manv).get(0).get(0))
        .isEqualTo(1);
  }

  @Test
  void passwordChangeRequiresTheCurrentPasswordAndThePolicy() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    Staff staff = createStaff(admin);
    Client client = login(staff.username(), staff.password());
    assertThat(client.post("/api/auth/password", java.util.Map.of("currentPassword", "not it", "newPassword", "a brand new passphrase")).status())
        .isEqualTo(400);
    assertThat(client.post("/api/auth/password", java.util.Map.of("currentPassword", staff.password(), "newPassword", "short")).status())
        .isEqualTo(400);
    assertThat(client.post("/api/auth/password", java.util.Map.of("currentPassword", staff.password(), "newPassword", "a brand new passphrase")).status())
        .isEqualTo(200);
    assertThat(new Client().post("/api/auth/login", new Login(staff.username(), staff.password())).status()).isEqualTo(401);
    assertThat(new Client().post("/api/auth/login", new Login(staff.username(), "a brand new passphrase")).status()).isEqualTo(200);
  }

  @Test
  void logsAndAuditRowsDoNotContainPasswords(CapturedOutput output) throws Exception {
    String marker = "Marker-Password-" + unique("x");
    new Client().post("/api/auth/login", new Login(ADMIN_USER, marker));
    new Client().post("/api/auth/login", new Login(marker, marker));
    assertThat(output.getAll()).contains("event=AUTH.LOGIN").doesNotContain(marker);
    assertThat(query("sa", "SELECT COUNT(*) FROM dbo.AUDIT_LOG WHERE TARGET_ID LIKE ? OR DETAIL LIKE ?", "%" + marker + "%", "%" + marker + "%")
        .get(0).get(0)).isEqualTo(0);
  }

  @Test
  void logoutInvalidatesTheSession() throws Exception {
    Client client = login(ADMIN_USER, ENV.adminPassword);
    assertThat(client.post("/api/auth/logout", null).status()).isEqualTo(200);
    assertThat(client.get("/api/auth/me").status()).isEqualTo(401);
  }
}
