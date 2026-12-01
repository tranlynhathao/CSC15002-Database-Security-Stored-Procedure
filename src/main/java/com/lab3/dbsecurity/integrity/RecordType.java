package com.lab3.dbsecurity.integrity;

import java.util.List;

/** The signed record kinds and the exact fields each signature covers. */
public enum RecordType {
  /** An encrypted exam score: who entered which ciphertext for which student and course. */
  GRADE(List.of("masv", "mahp", "version", "signer", "ciphertext_sha256")),
  /** An encrypted salary: which administrator stored which ciphertext for which employee. */
  SALARY(List.of("manv", "version", "signer", "ciphertext_sha256")),
  /** An employee's registered encryption public key. */
  PUBKEY(List.of("manv", "version", "signer", "pubkey_sha256"));

  private final List<String> fieldNames;

  RecordType(List<String> fieldNames) {
    this.fieldNames = fieldNames;
  }

  public List<String> fieldNames() {
    return fieldNames;
  }
}
