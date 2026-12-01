package com.lab3.dbsecurity.integrity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.lab3.dbsecurity.audit.AuditService;
import com.lab3.dbsecurity.integrity.RecordSigner.KeyEntry;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IntegrityServiceTest {

  @TempDir Path dir;
  private KeyPair key;
  private FileVersionCheckpointStore checkpoints;
  private AuditService audit;
  private IntegrityService service;
  private final byte[] ciphertext = "ciphertext-v1".getBytes(StandardCharsets.UTF_8);

  @BeforeEach
  void setUp() throws Exception {
    key = RecordSignerTest.ed25519();
    checkpoints = new FileVersionCheckpointStore(dir.resolve("checkpoints.log"));
    audit = mock(AuditService.class);
    service = new IntegrityService(new RecordSigner("k1", List.of(new KeyEntry("k1", key.getPublic(), key.getPrivate()))), checkpoints, audit);
  }

  private IntegrityService.Signed write(String masv, String mahp, int dbVersion, String signer, byte[] ct) {
    int next = service.nextVersion(IntegrityService.gradeKey(masv, mahp), dbVersion, signer);
    IntegrityService.Signed signed = service.signGrade(masv, mahp, next, signer, ct);
    service.checkpoint(IntegrityService.gradeKey(masv, mahp), next);
    return signed;
  }

  @Test
  void authorizedWriteVerifies() {
    var s = write("SV1", "HP1", 0, "NV1", ciphertext);
    assertThat(s.version()).isEqualTo(1);
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, s.kid(), s.signature())).isEqualTo(IntegrityStatus.VERIFIED);
  }

  @Test
  void modifiedCiphertextContextOrSignerFailsVerification() {
    var s = write("SV1", "HP1", 0, "NV1", ciphertext);
    byte[] other = "forged".getBytes(StandardCharsets.UTF_8);
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", other, s.kid(), s.signature())).isEqualTo(IntegrityStatus.INVALID_SIGNATURE);
    assertThat(service.verifyGrade("SV2", "HP1", 1, "NV1", ciphertext, s.kid(), s.signature())).isEqualTo(IntegrityStatus.INVALID_SIGNATURE);
    assertThat(service.verifyGrade("SV1", "HP2", 1, "NV1", ciphertext, s.kid(), s.signature())).isEqualTo(IntegrityStatus.INVALID_SIGNATURE);
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV2", ciphertext, s.kid(), s.signature())).isEqualTo(IntegrityStatus.INVALID_SIGNATURE);
  }

  @Test
  void replayingAnOlderSignedVersionIsDetectedAsRollback() {
    var v1 = write("SV1", "HP1", 0, "NV1", ciphertext);
    byte[] ct2 = "ciphertext-v2".getBytes(StandardCharsets.UTF_8);
    var v2 = write("SV1", "HP1", 1, "NV1", ct2);
    assertThat(v2.version()).isEqualTo(2);
    assertThat(service.verifyGrade("SV1", "HP1", 2, "NV1", ct2, v2.kid(), v2.signature())).isEqualTo(IntegrityStatus.VERIFIED);
    // A DBA restores the complete, correctly signed version 1 row.
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, v1.kid(), v1.signature()))
        .isEqualTo(IntegrityStatus.ROLLBACK_DETECTED);
  }

  @Test
  void writeAfterRollbackGetsAVersionAboveTheCheckpointAndIsAudited() {
    write("SV1", "HP1", 0, "NV1", ciphertext);
    write("SV1", "HP1", 1, "NV1", ciphertext);
    write("SV1", "HP1", 2, "NV1", ciphertext);
    // Database was rolled back to version 1; the next legitimate write must not look like a rollback.
    var next = write("SV1", "HP1", 1, "NV1", ciphertext);
    assertThat(next.version()).isEqualTo(4);
    assertThat(service.verifyGrade("SV1", "HP1", 4, "NV1", ciphertext, next.kid(), next.signature())).isEqualTo(IntegrityStatus.VERIFIED);
    verify(audit).record(eq("NV1"), eq("INTEGRITY.CHECKPOINT_AHEAD"), any(), any(), eq(AuditService.Outcome.FAILURE), any());
  }

  @Test
  void signedRecordWithoutCheckpointIsReportedAsSuch() {
    var s = service.signGrade("SV1", "HP1", 1, "NV1", ciphertext);
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, s.kid(), s.signature())).isEqualTo(IntegrityStatus.NOT_CHECKPOINTED);
  }

  @Test
  void unsignedAndUnknownKeyRecordsAreNeverVerified() throws Exception {
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, null, null)).isEqualTo(IntegrityStatus.UNSIGNED);
    var s = write("SV1", "HP1", 0, "NV1", ciphertext);
    assertThat(service.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, "kX", s.signature())).isEqualTo(IntegrityStatus.UNKNOWN_KEY);
  }

  @Test
  void checkpointSurvivesRestartAndKeyRotation() throws Exception {
    var v1 = write("SV1", "HP1", 0, "NV1", ciphertext);
    write("SV1", "HP1", 1, "NV1", ciphertext);

    KeyPair newKey = RecordSignerTest.ed25519();
    IntegrityService restarted =
        new IntegrityService(
            new RecordSigner(
                "k2", List.of(new KeyEntry("k1", key.getPublic(), null), new KeyEntry("k2", newKey.getPublic(), newKey.getPrivate()))),
            new FileVersionCheckpointStore(dir.resolve("checkpoints.log")),
            audit);
    assertThat(restarted.verifyGrade("SV1", "HP1", 1, "NV1", ciphertext, v1.kid(), v1.signature()))
        .isEqualTo(IntegrityStatus.ROLLBACK_DETECTED);
    var v3 = restarted.signGrade("SV1", "HP1", 3, "NV1", ciphertext);
    assertThat(v3.kid()).isEqualTo("k2");
  }

  @Test
  void legitimateDeletionForgetsCheckpoints() {
    write("SV1", "HP1", 0, "NV1", ciphertext);
    write("SV1", "HP2", 0, "NV1", ciphertext);
    assertThat(service.checkpointsWithPrefix(IntegrityService.gradePrefix("SV1"))).hasSize(2);
    service.forgetPrefix(IntegrityService.gradePrefix("SV1"));
    assertThat(service.checkpointsWithPrefix(IntegrityService.gradePrefix("SV1"))).isEmpty();
    verify(audit, never()).record(any(), eq("INTEGRITY.CHECKPOINT_AHEAD"), any(), any(), any(), any());
  }

  @Test
  void checkpointJournalRejectsUnsafeKeysAndCorruption() throws Exception {
    assertThatThrownBy(() -> checkpoints.advance("GRADE/SV1\nA\tGRADE/X/Y\t99", 1)).isInstanceOf(IllegalArgumentException.class);
    Path corrupt = dir.resolve("corrupt.log");
    Files.writeString(corrupt, "A\tGRADE/SV1/HP1\t1\ngarbage line\n");
    assertThatThrownBy(() -> new FileVersionCheckpointStore(corrupt)).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void checkpointNeverMovesBackwards() {
    checkpoints.advance("GRADE/SV1/HP1", 5);
    checkpoints.advance("GRADE/SV1/HP1", 3);
    assertThat(checkpoints.latest("GRADE/SV1/HP1")).hasValue(5);
  }
}
