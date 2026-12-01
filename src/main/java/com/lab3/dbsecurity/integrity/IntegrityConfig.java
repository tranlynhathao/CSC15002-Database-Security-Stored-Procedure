package com.lab3.dbsecurity.integrity;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Loads the record-signing key ring from PEM files that live outside the database.
 *
 * <pre>
 * app.integrity.active-kid=k2026a
 * app.integrity.keys-dir=/run/secrets/integrity    # contains &lt;kid&gt;.pub.pem for every trusted key
 *                                                  # and &lt;kid&gt;.key.pem for the active key only
 * app.integrity.checkpoint-file=/var/lib/dbsec/checkpoints.log
 * </pre>
 *
 * The application refuses to start without a valid active key: there is no silent fallback to an
 * ephemeral key, which would make every stored signature unverifiable after a restart.
 */
@Configuration
public class IntegrityConfig {

  @Bean
  RecordSigner recordSigner(
      @Value("${app.integrity.active-kid}") String activeKid, @Value("${app.integrity.keys-dir}") Path keysDir) {
    return new RecordSigner(activeKid, loadKeyRing(keysDir, activeKid));
  }

  @Bean
  VersionCheckpointStore versionCheckpointStore(@Value("${app.integrity.checkpoint-file}") Path file) {
    return new FileVersionCheckpointStore(file);
  }

  static List<RecordSigner.KeyEntry> loadKeyRing(Path dir, String activeKid) {
    List<RecordSigner.KeyEntry> ring = new ArrayList<>();
    try (var files = Files.list(dir)) {
      for (Path pub : files.filter(p -> p.getFileName().toString().endsWith(".pub.pem")).sorted().toList()) {
        String kid = pub.getFileName().toString().replace(".pub.pem", "");
        PrivateKey privateKey = null;
        Path keyFile = dir.resolve(kid + ".key.pem");
        if (kid.equals(activeKid) && Files.exists(keyFile)) {
          privateKey = readPrivate(keyFile);
        }
        ring.add(new RecordSigner.KeyEntry(kid, readPublic(pub), privateKey));
      }
    } catch (IOException e) {
      throw new UncheckedIOException("cannot read integrity key directory " + dir, e);
    }
    return ring;
  }

  static PublicKey readPublic(Path file) {
    try {
      return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pemBody(file, "PUBLIC KEY")));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("invalid Ed25519 public key " + file.getFileName(), e);
    }
  }

  static PrivateKey readPrivate(Path file) {
    try {
      return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pemBody(file, "PRIVATE KEY")));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("invalid Ed25519 private key " + file.getFileName(), e);
    }
  }

  private static byte[] pemBody(Path file, String label) {
    try {
      String pem = Files.readString(file, StandardCharsets.US_ASCII);
      String begin = "-----BEGIN " + label + "-----";
      String end = "-----END " + label + "-----";
      int from = pem.indexOf(begin);
      int to = pem.indexOf(end);
      if (from < 0 || to < from) {
        throw new IllegalStateException("not a " + label + " PEM: " + file.getFileName());
      }
      return Base64.getMimeDecoder().decode(pem.substring(from + begin.length(), to));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
