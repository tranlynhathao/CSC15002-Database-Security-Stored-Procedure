package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.LoginRequest;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.exception.UnauthorizedException;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.repository.AuthRepository;
import java.sql.SQLException;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

  @Autowired private AuthRepository authRepository;

  public Employee login(LoginRequest request) {
    String manv =
        request.getManv() == null ? "" : request.getManv().trim().toUpperCase(Locale.ROOT);
    String matkhau = request.getMatkhau() == null ? "" : request.getMatkhau();

    if (manv.isBlank()) {
      throw new BusinessException("Employee ID is required.");
    }
    if (matkhau.isBlank()) {
      throw new BusinessException("Password is required.");
    }

    try {
      Employee employee = authRepository.login(manv, matkhau);
      if (employee == null) {
        throw new BusinessException("Employee ID or password is incorrect.");
      }
      return employee;
    } catch (DataAccessException e) {
      throw new BusinessException(extractMessage(e));
    }
  }

  public Employee getCurrentEmployee(String manv) {
    try {
      Employee employee = authRepository.findByManv(manv);
      if (employee == null) {
        throw new UnauthorizedException("The current session is no longer valid. Please sign in again.");
      }
      return employee;
    } catch (DataAccessException e) {
      String message = extractMessage(e).toLowerCase(Locale.ROOT);
      if (message.contains("does not exist") || message.contains("not found")) {
        throw new UnauthorizedException("The current session is no longer valid. Please sign in again.");
      }
      throw e;
    }
  }

  private String extractMessage(DataAccessException e) {
    Throwable cause = e;
    while (cause.getCause() != null) cause = cause.getCause();
    if (cause instanceof SQLException sqlEx) {
      String msg = sqlEx.getMessage();
      if (msg != null) {
        int nl = msg.indexOf('\n');
        return (nl > 0 ? msg.substring(0, nl) : msg).trim();
      }
    }
    return "Employee ID or password is incorrect.";
  }
}
