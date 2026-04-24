package com.lab3.dbsecurity.dto;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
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
  void loginRequestShouldRequireUsernameAndClientHash() {
    LoginRequest request = new LoginRequest();
    request.setTendn("   ");
    request.setMatkhauHash("not-a-sha1");

    Set<String> messages =
        validator.validate(request).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertTrue(messages.contains("Username is required."));
    assertTrue(messages.contains("Password hash must be a 40-character SHA1 hex string."));
  }

  @Test
  void employeeCreateRequestShouldRejectInvalidPublicKeyAndHash() {
    EmployeeCreateRequest request = new EmployeeCreateRequest();
    request.setManv("NV003");
    request.setHoten("Test Employee");
    request.setEmail("employee@example.com");
    request.setLuongEncrypted("ciphertext");
    request.setTendn("employeeUser");
    request.setMkHash("123");
    request.setPub("");

    Set<String> messages =
        validator.validate(request).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertTrue(messages.contains("Password hash must be a 40-character SHA1 hex string."));
    assertTrue(messages.contains("Public key is required."));
  }

  @Test
  void employeeCreateRequestShouldAllowLongPemPublicKey() {
    EmployeeCreateRequest request = new EmployeeCreateRequest();
    request.setManv("NV003");
    request.setHoten("Test Employee");
    request.setEmail("employee@example.com");
    request.setLuongEncrypted("ciphertext");
    request.setTendn("employeeUser");
    request.setMkHash("cbb66ff34abf4b0f76c8c8f64d2675c4d59ef2ce");
    request.setPub("-----BEGIN PUBLIC KEY-----" + "A".repeat(1200) + "-----END PUBLIC KEY-----");

    Set<String> messages =
        validator.validate(request).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertFalse(messages.contains("Public key must be at most 500 characters."));
  }

  @Test
  void employeePublicKeyUpdateRequestShouldRequirePublicKey() {
    EmployeePublicKeyUpdateRequest request = new EmployeePublicKeyUpdateRequest();
    request.setPub("   ");

    Set<String> messages =
        validator.validate(request).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertTrue(messages.contains("Public key is required."));
  }

  @Test
  void studentDtoShouldRejectFutureBirthDateAndWhitespaceUsername() {
    StudentDto dto = new StudentDto();
    dto.setMasv("SV001");
    dto.setHoten("Alice Parker");
    dto.setMalop("L001");
    dto.setNgaysinh(LocalDate.now().plusDays(1));
    dto.setTendn("sv 001");
    dto.setMatkhauHash("not-a-sha1");

    Set<String> messages =
        validator.validate(dto).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertTrue(messages.contains("Date of birth must not be in the future."));
    assertTrue(messages.contains("Username must not contain spaces."));
    assertTrue(messages.contains("Password hash must be a 40-character SHA1 hex string."));
  }

  @Test
  void encryptedGradeRequestShouldRequireCiphertext() {
    EncryptedGradeRequest request = new EncryptedGradeRequest();
    request.setMasv("SV001");
    request.setMahp("HP001");
    request.setDiemthiEncrypted(" ");

    Set<String> messages =
        validator.validate(request).stream()
            .map(ConstraintViolation::getMessage)
            .collect(Collectors.toSet());

    assertTrue(messages.contains("Encrypted exam score is required."));
  }
}
