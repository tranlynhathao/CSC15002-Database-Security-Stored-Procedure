package com.lab3.dbsecurity.dto;

import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class DtoValidationTest {

  private static ValidatorFactory factory;
  private static Validator validator;

  @BeforeAll
  static void setUpValidator() {
    factory = Validation.buildDefaultValidatorFactory();
    validator = factory.getValidator();
  }

  @AfterAll
  static void closeFactory() {
    if (factory != null) {
      factory.close();
    }
  }

  @Test
  void loginRequestShouldRequireManvAndPassword() {
    LoginRequest request = new LoginRequest();
    request.setManv("   ");
    request.setMatkhau("");

    Set<String> messages = validator.validate(request).stream()
        .map(ConstraintViolation::getMessage)
        .collect(Collectors.toSet());

    assertTrue(messages.contains("Employee ID is required."));
    assertTrue(messages.contains("Password is required."));
  }

  @Test
  void studentDtoShouldRejectFutureBirthDateAndWhitespaceUsername() {
    StudentDto dto = new StudentDto();
    dto.setMasv("SV001");
    dto.setHoten("Alice Parker");
    dto.setMalop("L001");
    dto.setNgaysinh(LocalDate.now().plusDays(1));
    dto.setTendn("sv 001");

    Set<String> messages = validator.validate(dto).stream()
        .map(ConstraintViolation::getMessage)
        .collect(Collectors.toSet());

    assertTrue(messages.contains("Date of birth must not be in the future."));
    assertTrue(messages.contains("Username must not contain spaces."));
  }

  @Test
  void gradeDtoShouldRejectScoreOutsideAllowedRange() {
    GradeDto dto = new GradeDto();
    dto.setMasv("SV001");
    dto.setMahp("HP001");
    dto.setDiemthi(new BigDecimal("10.50"));

    Set<String> messages = validator.validate(dto).stream()
        .map(ConstraintViolation::getMessage)
        .collect(Collectors.toSet());

    assertTrue(messages.contains("Exam score must be less than or equal to 10."));
  }
}
