package com.lab3.dbsecurity.integrity;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Ed25519 signatures over a canonical encoding of a record.
 *
 * <p>Canonical form: the domain separator, record type, key id and every field name and value
 * are written in a fixed order, each prefixed with its 4-byte big-endian length. Length prefixes
 * make the encoding injective (no two different field lists encode to the same bytes), and the
 * key id is signed so a signature cannot be re-labelled with another key id.
 *
 * <p>The key ring holds the active signing key plus retired verification-only public keys, so
 * records signed before a rotation still verify. Keys come from files outside the database.
 */
public final class RecordSigner {

  static final String DOMAIN = "dbsec-record-signature/v1";

  public record KeyEntry(String kid, PublicKey publicKey, PrivateKey privateKey) {
    public KeyEntry {
      Objects.requireNonNull(kid, "kid");
      Objects.requireNonNull(publicKey, "publicKey");
      if (!kid.matches("^[A-Za-z0-9._-]{1,64}$")) {
        throw new IllegalArgumentException("invalid key id");
      }
    }
  }

  public record SignatureValue(String kid, byte[] signature) {}

  private final String activeKid;
  private final Map<String, KeyEntry> keys;

  public RecordSigner(String activeKid, Iterable<KeyEntry> keyRing) {
    Map<String, KeyEntry> ring = new LinkedHashMap<>();
    for (KeyEntry entry : keyRing) {
      if (ring.put(entry.kid(), entry) != null) {
        throw new IllegalArgumentException("duplicate key id " + entry.kid());
      }
    }
    KeyEntry active = ring.get(activeKid);
    if (active == null || active.privateKey() == null) {
      throw new IllegalArgumentException("active signing key " + activeKid + " has no private key");
    }
    this.activeKid = activeKid;
    this.keys = Map.copyOf(ring);
  }

  public String activeKid() {
    return activeKid;
  }

  public SignatureValue sign(RecordType type, Map<String, String> fields) {
    KeyEntry active = keys.get(activeKid);
    try {
      Signature signer = Signature.getInstance("Ed25519");
      signer.initSign(active.privateKey());
      signer.update(canonical(type, activeKid, fields));
      return new SignatureValue(activeKid, signer.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("record signing failed", e);
    }
  }

  public enum Verification {
    VALID,
    UNKNOWN_KEY,
    INVALID
  }

  public Verification verify(RecordType type, Map<String, String> fields, String kid, byte[] signature) {
    if (kid == null || signature == null) {
      return Verification.INVALID;
    }
    KeyEntry entry = keys.get(kid);
    if (entry == null) {
      return Verification.UNKNOWN_KEY;
    }
    try {
      Signature verifier = Signature.getInstance("Ed25519");
      verifier.initVerify(entry.publicKey());
      verifier.update(canonical(type, kid, fields));
      return verifier.verify(signature) ? Verification.VALID : Verification.INVALID;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      // Malformed signature bytes are a verification failure, not a server error.
      return Verification.INVALID;
    }
  }

  static byte[] canonical(RecordType type, String kid, Map<String, String> fields) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeField(out, DOMAIN);
    writeField(out, type.name());
    writeField(out, kid);
    for (String name : type.fieldNames()) {
      String value = fields.get(name);
      if (value == null) {
        throw new IllegalArgumentException("missing field " + name + " for " + type);
      }
      writeField(out, name);
      writeField(out, value);
    }
    if (fields.size() != type.fieldNames().size()) {
      throw new IllegalArgumentException("unexpected fields for " + type);
    }
    return out.toByteArray();
  }

  private static void writeField(ByteArrayOutputStream out, String value) {
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
    out.writeBytes(bytes);
  }
}
