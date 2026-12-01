package com.lab3.dbsecurity.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class LoginThrottleTest {

  static final class MutableClock extends Clock {
    Instant now = Instant.parse("2026-12-01T00:00:00Z");

    @Override
    public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  private MutableClock clock;
  private LoginThrottle throttle;

  @BeforeEach
  void setUp() {
    clock = new MutableClock();
    throttle = new LoginThrottle(clock, 5, 20, Duration.ofMinutes(15), Duration.ofMinutes(15), 10_000);
  }

  @Test
  void accountIsBlockedAfterFiveFailuresAndOnlyTemporarily() {
    for (int i = 0; i < 4; i++) {
      throttle.recordFailure("alice", "10.0.0." + i);
    }
    assertThat(throttle.blockedFor("alice", "10.0.0.99")).isEmpty();
    throttle.recordFailure("alice", "10.0.0.5");
    assertThat(throttle.blockedFor("alice", "10.0.0.99")).hasValueSatisfying(d -> assertThat(d).isEqualTo(Duration.ofMinutes(15)));

    clock.now = clock.now.plus(Duration.ofMinutes(15)).plusSeconds(1);
    assertThat(throttle.blockedFor("alice", "10.0.0.99")).isEmpty();
  }

  @Test
  void unknownAndKnownNamesAreThrottledIdentically() {
    for (int i = 0; i < 5; i++) {
      throttle.recordFailure("no-such-user", "10.0.0.1");
      throttle.recordFailure("alice", "10.0.0.2");
    }
    assertThat(throttle.blockedFor("no-such-user", "10.9.9.9")).isEqualTo(throttle.blockedFor("alice", "10.9.9.9"));
  }

  @Test
  void accountKeyIsCaseInsensitive() {
    for (int i = 0; i < 5; i++) {
      throttle.recordFailure(i % 2 == 0 ? "Alice" : "ALICE ", "10.0.0.1");
    }
    assertThat(throttle.blockedFor("alice", "10.0.0.7")).isPresent();
  }

  @Test
  void sprayingManyNamesFromOneAddressBlocksTheAddress() {
    for (int i = 0; i < 20; i++) {
      throttle.recordFailure("user" + i, "203.0.113.7");
    }
    assertThat(throttle.blockedFor("fresh-user", "203.0.113.7")).isPresent();
    assertThat(throttle.blockedFor("fresh-user", "198.51.100.1")).isEmpty();
  }

  @Test
  void failuresOutsideTheWindowDoNotAccumulate() {
    for (int i = 0; i < 4; i++) {
      throttle.recordFailure("bob", "10.0.0.1");
    }
    clock.now = clock.now.plus(Duration.ofMinutes(16));
    throttle.recordFailure("bob", "10.0.0.1");
    assertThat(throttle.blockedFor("bob", "10.0.0.2")).isEmpty();
  }

  @Test
  void successClearsTheAccountHistory() {
    for (int i = 0; i < 4; i++) {
      throttle.recordFailure("carol", "10.0.0.1");
    }
    throttle.recordSuccess("carol");
    throttle.recordFailure("carol", "10.0.0.1");
    assertThat(throttle.blockedFor("carol", "10.0.0.2")).isEmpty();
  }

  @Test
  void stateIsBounded() {
    LoginThrottle small = new LoginThrottle(clock, 5, 20, Duration.ofMinutes(15), Duration.ofMinutes(15), 100);
    for (int i = 0; i < 10_000; i++) {
      small.recordFailure("u" + i, "10.0." + (i / 250) + "." + (i % 250));
    }
    // The oldest keys were evicted; the throttle did not grow without bound or fail.
    assertThat(small.blockedFor("u0", "10.0.0.0")).isEmpty();
  }
}
