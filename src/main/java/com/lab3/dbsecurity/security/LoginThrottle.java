package com.lab3.dbsecurity.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Bounded, in-memory sign-in throttling.
 *
 * <ul>
 *   <li>Per account name: after {@code accountMaxFailures} failures inside {@code window}, the
 *       name is blocked for {@code blockDuration}. The key is the submitted name, whether or not
 *       the account exists, so throttling does not reveal account existence.
 *   <li>Per client address: after {@code ipMaxFailures} failures inside {@code window}, the
 *       address is blocked for {@code blockDuration}. This limits password spraying across names.
 *   <li>Blocks are temporary; there is no permanent lockout an attacker could use to deny service
 *       indefinitely.
 * </ul>
 *
 * <p>Limitations: state lives in one JVM (not shared between instances, lost on restart); the
 * client address is the TCP peer address unless a trusted proxy is configured.
 */
@Component
public class LoginThrottle {

  private final Clock clock;
  private final int accountMaxFailures;
  private final int ipMaxFailures;
  private final Duration window;
  private final Duration blockDuration;
  private final Map<String, Bucket> entries;

  public LoginThrottle(
      Clock clock,
      @Value("${app.login-throttle.account-max-failures:5}") int accountMaxFailures,
      @Value("${app.login-throttle.ip-max-failures:20}") int ipMaxFailures,
      @Value("${app.login-throttle.window:PT15M}") Duration window,
      @Value("${app.login-throttle.block:PT15M}") Duration blockDuration,
      @Value("${app.login-throttle.max-entries:10000}") int maxEntries) {
    this.clock = clock;
    this.accountMaxFailures = accountMaxFailures;
    this.ipMaxFailures = ipMaxFailures;
    this.window = window;
    this.blockDuration = blockDuration;
    this.entries =
        new LinkedHashMap<>(256, 0.75f, true) {
          @Override
          protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
            return size() > maxEntries;
          }
        };
  }

  /** Returns the remaining block time if either key is blocked. */
  public synchronized Optional<Duration> blockedFor(String account, String clientAddress) {
    Instant now = clock.instant();
    Duration longest = Duration.ZERO;
    for (String key : new String[] {accountKey(account), ipKey(clientAddress)}) {
      Bucket entry = entries.get(key);
      if (entry != null && entry.blockedUntil != null && entry.blockedUntil.isAfter(now)) {
        Duration remaining = Duration.between(now, entry.blockedUntil);
        if (remaining.compareTo(longest) > 0) {
          longest = remaining;
        }
      }
    }
    return longest.isZero() ? Optional.empty() : Optional.of(longest);
  }

  public synchronized void recordFailure(String account, String clientAddress) {
    Instant now = clock.instant();
    register(accountKey(account), accountMaxFailures, now);
    register(ipKey(clientAddress), ipMaxFailures, now);
  }

  /** A successful sign-in clears the account's failure history (not the address's). */
  public synchronized void recordSuccess(String account) {
    entries.remove(accountKey(account));
  }

  private void register(String key, int maxFailures, Instant now) {
    Bucket entry = entries.computeIfAbsent(key, k -> new Bucket());
    Instant cutoff = now.minus(window);
    while (!entry.failures.isEmpty() && !entry.failures.peekFirst().isAfter(cutoff)) {
      entry.failures.pollFirst();
    }
    entry.failures.addLast(now);
    while (entry.failures.size() > maxFailures) {
      entry.failures.pollFirst();
    }
    if (entry.failures.size() >= maxFailures) {
      entry.blockedUntil = now.plus(blockDuration);
      entry.failures.clear();
    }
  }

  private static String accountKey(String account) {
    return "a:" + (account == null ? "" : account.trim().toLowerCase(Locale.ROOT));
  }

  private static String ipKey(String clientAddress) {
    return "i:" + (clientAddress == null ? "" : clientAddress);
  }

  private static final class Bucket {
    private final Deque<Instant> failures = new ArrayDeque<>();
    private Instant blockedUntil;
  }
}
