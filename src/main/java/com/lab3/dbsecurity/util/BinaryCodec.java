package com.lab3.dbsecurity.util;

import java.util.Base64;

public final class BinaryCodec {

  private BinaryCodec() {}

  public static String toBase64(byte[] value) {
    if (value == null || value.length == 0) {
      return null;
    }
    return Base64.getEncoder().encodeToString(value);
  }

  public static byte[] fromBase64(String value) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    if (trimmed.isEmpty()) {
      return null;
    }
    return Base64.getDecoder().decode(trimmed);
  }

  public static byte[] fromHex(String value) {
    if (value == null) {
      return null;
    }
    String normalized = value.trim();
    if (normalized.isEmpty()) {
      return null;
    }
    if ((normalized.length() & 1) != 0) {
      throw new IllegalArgumentException("Hex value must contain an even number of characters.");
    }

    byte[] result = new byte[normalized.length() / 2];
    for (int i = 0; i < normalized.length(); i += 2) {
      int high = Character.digit(normalized.charAt(i), 16);
      int low = Character.digit(normalized.charAt(i + 1), 16);
      if (high < 0 || low < 0) {
        throw new IllegalArgumentException("Hex value contains non-hex characters.");
      }
      result[i / 2] = (byte) ((high << 4) + low);
    }
    return result;
  }
}
