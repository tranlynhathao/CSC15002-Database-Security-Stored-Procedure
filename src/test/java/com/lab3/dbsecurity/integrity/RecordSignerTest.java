package com.lab3.dbsecurity.integrity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.lab3.dbsecurity.integrity.RecordSigner.KeyEntry;
import com.lab3.dbsecurity.integrity.RecordSigner.Verification;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RecordSignerTest {

  static KeyPair ed25519() throws Exception {
    return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
  }

  static Map<String, String> grade(String masv, String mahp, String version, String signer, String digest) {
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("masv", masv);
    fields.put("mahp", mahp);
    fields.put("version", version);
    fields.put("signer", signer);
    fields.put("ciphertext_sha256", digest);
    return fields;
  }

  @Test
  void validSignatureVerifies() throws Exception {
    KeyPair k = ed25519();
    RecordSigner signer = new RecordSigner("k1", List.of(new KeyEntry("k1", k.getPublic(), k.getPrivate())));
    var fields = grade("SV1", "HP1", "1", "NV1", "aa");
    var sig = signer.sign(RecordType.GRADE, fields);
    assertThat(sig.kid()).isEqualTo("k1");
    assertThat(sig.signature()).hasSize(64);
    assertThat(signer.verify(RecordType.GRADE, fields, "k1", sig.signature())).isEqualTo(Verification.VALID);
  }

  @Test
  void anyChangedFieldInvalidatesTheSignature() throws Exception {
    KeyPair k = ed25519();
    RecordSigner signer = new RecordSigner("k1", List.of(new KeyEntry("k1", k.getPublic(), k.getPrivate())));
    byte[] sig = signer.sign(RecordType.GRADE, grade("SV1", "HP1", "3", "NV1", "aa")).signature();

    assertThat(signer.verify(RecordType.GRADE, grade("SV2", "HP1", "3", "NV1", "aa"), "k1", sig)).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, grade("SV1", "HP2", "3", "NV1", "aa"), "k1", sig)).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, grade("SV1", "HP1", "2", "NV1", "aa"), "k1", sig)).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, grade("SV1", "HP1", "3", "NV9", "aa"), "k1", sig)).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, grade("SV1", "HP1", "3", "NV1", "ab"), "k1", sig)).isEqualTo(Verification.INVALID);
  }

  @Test
  void signatureIsBoundToRecordTypeAndKeyId() throws Exception {
    KeyPair k1 = ed25519();
    RecordSigner signer =
        new RecordSigner(
            "k1",
            List.of(new KeyEntry("k1", k1.getPublic(), k1.getPrivate()), new KeyEntry("k1-alias", k1.getPublic(), null)));
    Map<String, String> salary = new LinkedHashMap<>(Map.of("manv", "NV1", "version", "1", "signer", "NV0", "ciphertext_sha256", "aa"));
    byte[] sig = signer.sign(RecordType.SALARY, salary).signature();
    // Same key material under another kid: the kid is part of the signed bytes.
    assertThat(signer.verify(RecordType.SALARY, salary, "k1-alias", sig)).isEqualTo(Verification.INVALID);
  }

  @Test
  void unknownKeyIdAndForgedOrMalformedSignaturesAreRejected() throws Exception {
    KeyPair trusted = ed25519();
    KeyPair attacker = ed25519();
    RecordSigner signer = new RecordSigner("k1", List.of(new KeyEntry("k1", trusted.getPublic(), trusted.getPrivate())));
    RecordSigner attackerSigner = new RecordSigner("k1", List.of(new KeyEntry("k1", attacker.getPublic(), attacker.getPrivate())));
    var fields = grade("SV1", "HP1", "1", "NV1", "aa");

    byte[] forged = attackerSigner.sign(RecordType.GRADE, fields).signature();
    assertThat(signer.verify(RecordType.GRADE, fields, "k1", forged)).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, fields, "k9", forged)).isEqualTo(Verification.UNKNOWN_KEY);
    assertThat(signer.verify(RecordType.GRADE, fields, "k1", new byte[] {1, 2, 3})).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, fields, "k1", new byte[64])).isEqualTo(Verification.INVALID);
    assertThat(signer.verify(RecordType.GRADE, fields, null, forged)).isEqualTo(Verification.INVALID);
  }

  @Test
  void rotationKeepsHistoricalSignaturesVerifiable() throws Exception {
    KeyPair old = ed25519();
    KeyPair current = ed25519();
    RecordSigner before = new RecordSigner("2026a", List.of(new KeyEntry("2026a", old.getPublic(), old.getPrivate())));
    var fields = grade("SV1", "HP1", "1", "NV1", "aa");
    byte[] historical = before.sign(RecordType.GRADE, fields).signature();

    RecordSigner after =
        new RecordSigner(
            "2026b",
            List.of(new KeyEntry("2026a", old.getPublic(), null), new KeyEntry("2026b", current.getPublic(), current.getPrivate())));
    assertThat(after.verify(RecordType.GRADE, fields, "2026a", historical)).isEqualTo(Verification.VALID);
    assertThat(after.sign(RecordType.GRADE, fields).kid()).isEqualTo("2026b");

    // Revoking the old key (removing it from the ring) makes its records unverifiable, never "valid".
    RecordSigner revoked = new RecordSigner("2026b", List.of(new KeyEntry("2026b", current.getPublic(), current.getPrivate())));
    assertThat(revoked.verify(RecordType.GRADE, fields, "2026a", historical)).isEqualTo(Verification.UNKNOWN_KEY);
  }

  @Test
  void canonicalEncodingIsInjective() {
    byte[] a = RecordSigner.canonical(RecordType.GRADE, "k", grade("SV1", "HP1", "1", "NV1", "aa"));
    byte[] b = RecordSigner.canonical(RecordType.GRADE, "k", grade("SV1H", "P1", "1", "NV1", "aa"));
    assertThat(a).isNotEqualTo(b);
  }

  @Test
  void missingOrExtraFieldsAreRejected() {
    var fields = grade("SV1", "HP1", "1", "NV1", "aa");
    fields.remove("signer");
    assertThatThrownBy(() -> RecordSigner.canonical(RecordType.GRADE, "k", fields)).isInstanceOf(IllegalArgumentException.class);
    var extra = grade("SV1", "HP1", "1", "NV1", "aa");
    extra.put("score", "10");
    assertThatThrownBy(() -> RecordSigner.canonical(RecordType.GRADE, "k", extra)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void activeKeyMustHaveAPrivateKey() throws Exception {
    KeyPair k = ed25519();
    assertThatThrownBy(() -> new RecordSigner("k1", List.of(new KeyEntry("k1", k.getPublic(), null))))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
