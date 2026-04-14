package com.lab3.dbsecurity.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class BinaryCodecTest {

  @Test
  void fromHexShouldDecodeSha1String() {
    byte[] actual = BinaryCodec.fromHex("0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33");
    assertEquals(20, actual.length);
  }

  @Test
  void base64RoundTripShouldPreserveBytes() {
    byte[] input = "ciphertext".getBytes(StandardCharsets.UTF_8);
    String encoded = BinaryCodec.toBase64(input);
    assertArrayEquals(input, BinaryCodec.fromBase64(encoded));
  }

  @Test
  void fromHexShouldRejectInvalidCharacters() {
    assertThrows(IllegalArgumentException.class, () -> BinaryCodec.fromHex("xyz123"));
  }
}
