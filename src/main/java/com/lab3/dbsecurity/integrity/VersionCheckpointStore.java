package com.lab3.dbsecurity.integrity;

import java.util.Map;
import java.util.OptionalInt;

/**
 * Latest known version of each signed record, kept OUTSIDE the database.
 *
 * <p>Signatures prove who wrote a record but not that it is the newest one: a database
 * administrator can restore an older, correctly signed row. Comparing the stored version with
 * this checkpoint detects that rollback, provided the checkpoint is kept where the database
 * administrator cannot write.
 */
public interface VersionCheckpointStore {

  OptionalInt latest(String recordKey);

  /** Records a version; never lowers an existing checkpoint. */
  void advance(String recordKey, int version);

  /** Forgets a record that the application deleted legitimately. */
  void forget(String recordKey);

  /** All checkpointed records whose key starts with the prefix. */
  Map<String, Integer> withPrefix(String prefix);
}
