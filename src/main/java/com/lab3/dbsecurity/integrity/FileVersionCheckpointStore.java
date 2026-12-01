package com.lab3.dbsecurity.integrity;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.Map;
import java.util.OptionalInt;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Append-only checkpoint journal on the application host (a volume that is mounted into the
 * application container only, never into the database container).
 *
 * <p>Format: one line per event, {@code A<TAB>key<TAB>version} or {@code F<TAB>key}. Each append
 * is forced to disk before the call returns. The journal is replayed at start-up.
 *
 * <p>Scope: this protects against rollback by someone who controls the database but not the
 * application host. Someone who controls the application host can edit the journal and the
 * signing key; see THREAT_MODEL.md.
 */
public final class FileVersionCheckpointStore implements VersionCheckpointStore {

  private static final Pattern SAFE_KEY = Pattern.compile("^[A-Z]+(/[A-Za-z0-9_-]{1,40}){1,3}$");

  private final Map<String, Integer> latest = new HashMap<>();
  private final FileChannel channel;

  public FileVersionCheckpointStore(Path file) {
    try {
      Path parent = file.toAbsolutePath().getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      if (Files.exists(file)) {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
          replay(line);
        }
      }
      this.channel =
          FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);
    } catch (IOException e) {
      throw new UncheckedIOException("cannot open integrity checkpoint journal " + file, e);
    }
  }

  @Override
  public synchronized OptionalInt latest(String recordKey) {
    Integer version = latest.get(recordKey);
    return version == null ? OptionalInt.empty() : OptionalInt.of(version);
  }

  @Override
  public synchronized void advance(String recordKey, int version) {
    requireSafe(recordKey);
    Integer current = latest.get(recordKey);
    if (current != null && current >= version) {
      return;
    }
    append("A\t" + recordKey + "\t" + version + "\n");
    latest.put(recordKey, version);
  }

  @Override
  public synchronized void forget(String recordKey) {
    requireSafe(recordKey);
    if (latest.remove(recordKey) != null) {
      append("F\t" + recordKey + "\n");
    }
  }

  @Override
  public synchronized Map<String, Integer> withPrefix(String prefix) {
    Map<String, Integer> result = new TreeMap<>();
    latest.forEach((key, version) -> {
      if (key.startsWith(prefix)) {
        result.put(key, version);
      }
    });
    return result;
  }

  private void replay(String line) {
    String[] parts = line.split("\t");
    if (parts.length == 3 && parts[0].equals("A") && SAFE_KEY.matcher(parts[1]).matches()) {
      latest.merge(parts[1], Integer.parseInt(parts[2]), Math::max);
    } else if (parts.length == 2 && parts[0].equals("F")) {
      latest.remove(parts[1]);
    } else if (!line.isBlank()) {
      throw new IllegalStateException("corrupt integrity checkpoint journal line");
    }
  }

  private void append(String line) {
    try {
      channel.write(ByteBuffer.wrap(line.getBytes(StandardCharsets.UTF_8)));
      channel.force(true);
    } catch (IOException e) {
      throw new UncheckedIOException("cannot write integrity checkpoint journal", e);
    }
  }

  private static void requireSafe(String key) {
    if (!SAFE_KEY.matcher(key).matches()) {
      throw new IllegalArgumentException("unsafe checkpoint key");
    }
  }
}
