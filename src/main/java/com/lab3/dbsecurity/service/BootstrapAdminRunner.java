package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.exception.ApiException;
import com.lab3.dbsecurity.repository.EmployeeRepository;
import com.lab3.dbsecurity.security.PasswordService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;

/**
 * Creates the first administrator when none exists. There are no default credentials: the
 * password is read from a file (a Docker secret) and the procedure refuses once an administrator
 * exists, so this cannot be used to add or reset administrators later.
 */
@Component
public class BootstrapAdminRunner implements ApplicationRunner {

  private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

  private final EmployeeRepository employees;
  private final PasswordService passwords;
  private final String manv;
  private final String username;
  private final String passwordFile;

  public BootstrapAdminRunner(
      EmployeeRepository employees,
      PasswordService passwords,
      @Value("${app.bootstrap.admin.manv:}") String manv,
      @Value("${app.bootstrap.admin.username:}") String username,
      @Value("${app.bootstrap.admin.password-file:}") String passwordFile) {
    this.employees = employees;
    this.passwords = passwords;
    this.manv = manv;
    this.username = username;
    this.passwordFile = passwordFile;
  }

  @Override
  public void run(ApplicationArguments args) throws Exception {
    if (manv.isBlank() || username.isBlank() || passwordFile.isBlank()) {
      return;
    }
    String password = Files.readString(Path.of(passwordFile), StandardCharsets.UTF_8).strip();
    try {
      passwords.validateNewPassword(password, username);
    } catch (ApiException e) {
      throw new IllegalStateException("bootstrap administrator password rejected: " + e.getMessage());
    }
    try {
      employees.bootstrapAdmin(manv, "Administrator", null, username, passwords.hash(password), "bootstrap");
      log.info("event=bootstrap.admin_created manv={}", manv);
    } catch (DataAccessException e) {
      Throwable cause = e.getMostSpecificCause();
      if (cause instanceof SQLException sql && sql.getErrorCode() == 50409) {
        log.info("event=bootstrap.skipped reason=administrator_exists");
      } else {
        throw e;
      }
    }
  }
}
