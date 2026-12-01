package com.lab3.dbsecurity.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.lab3.dbsecurity.exception.ApiException;
import java.security.KeyPairGenerator;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class RsaPublicKeysTest {

  static String pem(byte[] spki, boolean wrapped) {
    String body = Base64.getEncoder().encodeToString(spki);
    if (wrapped) {
      body = "\n" + body.replaceAll("(.{64})", "$1\n") + "\n";
    }
    return "-----BEGIN PUBLIC KEY-----" + body + "-----END PUBLIC KEY-----";
  }

  @Test
  void canonicalizesEquivalentEncodingsToOneForm() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    g.initialize(2048);
    byte[] spki = g.generateKeyPair().getPublic().getEncoded();
    String single = RsaPublicKeys.canonicalize(pem(spki, false));
    assertThat(RsaPublicKeys.canonicalize("  " + pem(spki, true) + "\r\n")).isEqualTo(single);
    assertThat(RsaPublicKeys.ciphertextLength(single)).isEqualTo(256);
  }

  @Test
  void rejectsWeakKeysOtherAlgorithmsAndGarbage() throws Exception {
    KeyPairGenerator rsa1024 = KeyPairGenerator.getInstance("RSA");
    rsa1024.initialize(1024);
    assertThatThrownBy(() -> RsaPublicKeys.canonicalize(pem(rsa1024.generateKeyPair().getPublic().getEncoded(), false)))
        .isInstanceOf(ApiException.class);
    byte[] ec = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic().getEncoded();
    assertThatThrownBy(() -> RsaPublicKeys.canonicalize(pem(ec, false))).isInstanceOf(ApiException.class);
    assertThatThrownBy(() -> RsaPublicKeys.canonicalize("-----BEGIN PUBLIC KEY-----AAAA-----END PUBLIC KEY-----"))
        .isInstanceOf(ApiException.class);
    assertThatThrownBy(() -> RsaPublicKeys.canonicalize("<script>-----BEGIN PUBLIC KEY-----")).isInstanceOf(ApiException.class);
  }
}
