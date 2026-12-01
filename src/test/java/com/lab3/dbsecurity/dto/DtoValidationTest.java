package com.lab3.dbsecurity.dto;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class DtoValidationTest {

  private static ValidatorFactory factory;
  private static Validator validator;

  @BeforeAll
  static void setUp() {
    factory = Validation.buildDefaultValidatorFactory();
    validator = factory.getValidator();
  }

  @AfterAll
  static void tearDown() {
    factory.close();
  }

  private static <T> Set<String> fields(Set<ConstraintViolation<T>> violations) {
    return violations.stream().map(v -> v.getPropertyPath().toString()).collect(Collectors.toSet());
  }

  @Test
  void loginRequiresUsernameAndPasswordAndBoundsTheirLength() {
    assertThat(fields(validator.validate(new Requests.Login("", "")))).containsExactlyInAnyOrder("tendn", "password");
    assertThat(fields(validator.validate(new Requests.Login("user", "x".repeat(129))))).containsExactly("password");
    assertThat(validator.validate(new Requests.Login("user", "a valid password"))).isEmpty();
  }

  @Test
  void loginToStringNeverContainsThePassword() {
    assertThat(new Requests.Login("user", "s3cret-value").toString()).doesNotContain("s3cret-value");
    assertThat(new Requests.CreateEmployee("NV1", "A", "a@b.c", "u", "STAFF", "s3cret-value").toString())
        .doesNotContain("s3cret-value");
  }

  @Test
  void createEmployeeAcceptsOnlyKnownRolesAndSafeIdentifiers() {
    var bad = new Requests.CreateEmployee("NV 1", "Name", "not-an-email", "has space", "ROOT", "");
    assertThat(fields(validator.validate(bad)))
        .containsExactlyInAnyOrder("manv", "email", "tendn", "role", "initialPassword");
    var good = new Requests.CreateEmployee("NV010", "Name", "a@example.test", "user10", "STAFF", "long enough password");
    assertThat(validator.validate(good)).isEmpty();
  }

  @Test
  void gradeRequestRejectsInjectionShapedIdentifiers() {
    var bad = new Requests.Grade("SV1'--", "HP001;DROP", "abc");
    assertThat(fields(validator.validate(bad))).containsExactlyInAnyOrder("masv", "mahp");
  }

  @Test
  void studentPasswordIsWriteOnlyAndUsernameRequired() throws Exception {
    StudentDto dto = new StudentDto();
    dto.setMasv("SV1");
    dto.setHoten("Name");
    dto.setMalop("L1");
    dto.setPassword("secret-password-123");
    assertThat(fields(validator.validate(dto))).containsExactly("tendn");

    dto.setTendn("sv1");
    String json = tools.jackson.databind.json.JsonMapper.builder().build().writeValueAsString(dto);
    assertThat(json).doesNotContain("secret-password-123").doesNotContain("password");
  }
}
