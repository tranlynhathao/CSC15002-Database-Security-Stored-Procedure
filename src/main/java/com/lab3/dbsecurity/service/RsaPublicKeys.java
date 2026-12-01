package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.exception.ApiException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Validates an employee's browser-generated encryption key (RSA-OAEP, SPKI) and re-encodes it in
 * one canonical single-line PEM form, so the signed digest and the stored value always agree.
 */
public final class RsaPublicKeys {

  public static final int MIN_MODULUS_BITS = 2048;
  public static final int MAX_MODULUS_BITS = 4096;
  private static final String BEGIN = "-----BEGIN PUBLIC KEY-----";
  private static final String END = "-----END PUBLIC KEY-----";

  private RsaPublicKeys() {}

  public static String canonicalize(String pem) {
    RSAPublicKey key = parse(pem);
    return BEGIN + Base64.getEncoder().encodeToString(key.getEncoded()) + END;
  }

  public static RSAPublicKey parse(String pem) {
    if (pem == null) {
      throw invalid();
    }
    String text = pem.trim();
    int from = text.indexOf(BEGIN);
    int to = text.indexOf(END);
    if (from != 0 || to < 0 || to + END.length() != text.length()) {
      throw invalid();
    }
    try {
      byte[] der = Base64.getMimeDecoder().decode(text.substring(BEGIN.length(), to));
      if (!(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der)) instanceof RSAPublicKey key)) {
        throw invalid();
      }
      int bits = key.getModulus().bitLength();
      if (bits < MIN_MODULUS_BITS || bits > MAX_MODULUS_BITS || !key.getPublicExponent().equals(BigInteger.valueOf(65537))) {
        throw invalid();
      }
      return key;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw invalid();
    }
  }

  /** RSA-OAEP ciphertext is exactly the modulus length. */
  public static int ciphertextLength(String pem) {
    return (parse(pem).getModulus().bitLength() + 7) / 8;
  }

  private static ApiException invalid() {
    return ApiException.badRequest("Public key must be an RSA-2048 to RSA-4096 SPKI PEM with exponent 65537.");
  }
}
