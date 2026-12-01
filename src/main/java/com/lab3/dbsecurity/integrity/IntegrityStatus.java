package com.lab3.dbsecurity.integrity;

/** Result of verifying a stored record against its signature and the external checkpoint. */
public enum IntegrityStatus {
  /** Signature valid and the version matches the external checkpoint. */
  VERIFIED,
  /** Signature valid, but no checkpoint exists for this record (checkpoint lost or record predates it). */
  NOT_CHECKPOINTED,
  /** Signature valid, but an older version than the checkpoint: the row was rolled back or replayed. */
  ROLLBACK_DETECTED,
  /** The signature does not match the stored values (modified grade, context, signer or version). */
  INVALID_SIGNATURE,
  /** Signed with a key id that is not in the trusted key ring. */
  UNKNOWN_KEY,
  /** No signature stored (for example a record migrated from the coursework database). */
  UNSIGNED,
  /** The checkpoint records this record, but the database no longer contains it. */
  MISSING;

  public boolean trusted() {
    return this == VERIFIED;
  }
}
