package com.lab3.dbsecurity.integrity;

import com.lab3.dbsecurity.audit.AuditService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalInt;
import org.springframework.stereotype.Service;

/**
 * Trust model (see docs/security/SECURITY_ARCHITECTURE.md):
 *
 * <ul>
 *   <li>Confidentiality of grades and salaries is end-to-end: the browser encrypts to the
 *       employee's RSA-OAEP public key and only that employee's browser can decrypt.
 *   <li>Authenticity is asserted by the application, which is the only component that knows who
 *       is signed in and whether they are authorized. After its authorization checks it signs
 *       (record identity, version, signer, SHA-256 of the ciphertext) with an Ed25519 key held
 *       outside the database. Verification uses the application's own key ring, never a key read
 *       from the database.
 *   <li>Rollback of a whole row to an older, correctly signed version is detected by comparing
 *       the version with an external checkpoint.
 * </ul>
 */
@Service
public class IntegrityService {

  public record Signed(int version, String kid, byte[] signature) {}

  private final RecordSigner signer;
  private final VersionCheckpointStore checkpoints;
  private final AuditService audit;

  public IntegrityService(RecordSigner signer, VersionCheckpointStore checkpoints, AuditService audit) {
    this.signer = signer;
    this.checkpoints = checkpoints;
    this.audit = audit;
  }

  public static String gradeKey(String masv, String mahp) {
    return "GRADE/" + masv + "/" + mahp;
  }

  public static String gradePrefix(String masv) {
    return "GRADE/" + masv + "/";
  }

  public static String salaryKey(String manv) {
    return "SALARY/" + manv;
  }

  public static String pubkeyKey(String manv) {
    return "PUBKEY/" + manv;
  }

  // ---------- signing ----------

  /**
   * The version for the next write is above both the database row and the checkpoint. If the
   * checkpoint is ahead of the database, the row was rolled back or deleted outside the
   * application; that is recorded, and the new write still gets a version the checkpoint accepts.
   */
  public int nextVersion(String recordKey, int databaseVersion, String actor) {
    OptionalInt checkpoint = checkpoints.latest(recordKey);
    if (checkpoint.isPresent() && checkpoint.getAsInt() > databaseVersion) {
      audit.record(
          actor, "INTEGRITY.CHECKPOINT_AHEAD", "RECORD", recordKey, AuditService.Outcome.FAILURE,
          "database_version=" + databaseVersion + ";checkpoint_version=" + checkpoint.getAsInt());
    }
    return Math.max(databaseVersion, checkpoint.orElse(0)) + 1;
  }

  public Signed signGrade(String masv, String mahp, int version, String signerManv, byte[] ciphertext) {
    return sign(RecordType.GRADE, gradeFields(masv, mahp, version, signerManv, ciphertext), version);
  }

  public Signed signSalary(String manv, int version, String signerManv, byte[] ciphertext) {
    return sign(RecordType.SALARY, salaryFields(manv, version, signerManv, ciphertext), version);
  }

  public Signed signPublicKey(String manv, int version, String publicKeyPem) {
    return sign(RecordType.PUBKEY, pubkeyFields(manv, version, publicKeyPem), version);
  }

  /** Called only after the database write committed. */
  public void checkpoint(String recordKey, int version) {
    checkpoints.advance(recordKey, version);
  }

  public void forget(String recordKey) {
    checkpoints.forget(recordKey);
  }

  public void forgetPrefix(String prefix) {
    checkpoints.withPrefix(prefix).keySet().forEach(checkpoints::forget);
  }

  public Map<String, Integer> checkpointsWithPrefix(String prefix) {
    return checkpoints.withPrefix(prefix);
  }

  // ---------- verification ----------

  public IntegrityStatus verifyGrade(
      String masv, String mahp, int version, String signerManv, byte[] ciphertext, String kid, byte[] signature) {
    return verify(
        RecordType.GRADE, gradeKey(masv, mahp), version, kid, signature,
        ciphertext == null ? null : gradeFields(masv, mahp, version, signerManv, ciphertext));
  }

  public IntegrityStatus verifySalary(
      String manv, int version, String signerManv, byte[] ciphertext, String kid, byte[] signature) {
    if (ciphertext == null && kid == null && signature == null && version == 0) {
      return IntegrityStatus.UNSIGNED;
    }
    return verify(
        RecordType.SALARY, salaryKey(manv), version, kid, signature,
        ciphertext == null || signerManv == null ? null : salaryFields(manv, version, signerManv, ciphertext));
  }

  public IntegrityStatus verifyPublicKey(String manv, int version, String publicKeyPem, String kid, byte[] signature) {
    return verify(
        RecordType.PUBKEY, pubkeyKey(manv), version, kid, signature,
        publicKeyPem == null ? null : pubkeyFields(manv, version, publicKeyPem));
  }

  private IntegrityStatus verify(
      RecordType type, String recordKey, int version, String kid, byte[] signature, Map<String, String> fields) {
    if (kid == null || signature == null || fields == null) {
      return IntegrityStatus.UNSIGNED;
    }
    RecordSigner.Verification result = signer.verify(type, fields, kid, signature);
    if (result == RecordSigner.Verification.UNKNOWN_KEY) {
      return IntegrityStatus.UNKNOWN_KEY;
    }
    if (result != RecordSigner.Verification.VALID) {
      return IntegrityStatus.INVALID_SIGNATURE;
    }
    OptionalInt checkpoint = checkpoints.latest(recordKey);
    if (checkpoint.isEmpty()) {
      return IntegrityStatus.NOT_CHECKPOINTED;
    }
    if (version < checkpoint.getAsInt()) {
      return IntegrityStatus.ROLLBACK_DETECTED;
    }
    if (version > checkpoint.getAsInt()) {
      // Valid signature on a newer version: the checkpoint write after a committed update was lost.
      checkpoints.advance(recordKey, version);
    }
    return IntegrityStatus.VERIFIED;
  }

  private Signed sign(RecordType type, Map<String, String> fields, int version) {
    RecordSigner.SignatureValue value = signer.sign(type, fields);
    return new Signed(version, value.kid(), value.signature());
  }

  // ---------- canonical field sets ----------

  static Map<String, String> gradeFields(String masv, String mahp, int version, String signerManv, byte[] ciphertext) {
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("masv", masv);
    fields.put("mahp", mahp);
    fields.put("version", Integer.toString(version));
    fields.put("signer", signerManv);
    fields.put("ciphertext_sha256", sha256Hex(ciphertext));
    return fields;
  }

  static Map<String, String> salaryFields(String manv, int version, String signerManv, byte[] ciphertext) {
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("manv", manv);
    fields.put("version", Integer.toString(version));
    fields.put("signer", signerManv);
    fields.put("ciphertext_sha256", sha256Hex(ciphertext));
    return fields;
  }

  static Map<String, String> pubkeyFields(String manv, int version, String publicKeyPem) {
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("manv", manv);
    fields.put("version", Integer.toString(version));
    fields.put("signer", manv);
    fields.put("pubkey_sha256", sha256Hex(publicKeyPem.getBytes(StandardCharsets.US_ASCII)));
    return fields;
  }

  static String sha256Hex(byte[] value) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
