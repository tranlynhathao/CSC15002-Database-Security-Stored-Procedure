package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.LoginRequest;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.exception.UnauthorizedException;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.repository.AuthRepository;
import com.lab3.dbsecurity.util.BinaryCodec;
import java.sql.SQLException;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

  @Autowired private AuthRepository authRepository;

  public Employee login(LoginRequest request) {
    String tendn = request.getTendn() == null ? "" : request.getTendn().trim();
    String matkhauHash = request.getMatkhauHash() == null ? "" : request.getMatkhauHash().trim();

    if (tendn.isBlank()) {
      throw new BusinessException("Username is required.");
    }
    if (matkhauHash.isBlank()) {
      throw new BusinessException("Client-side password hash is required.");
    }

    try {
      byte[] hashBytes = BinaryCodec.fromHex(matkhauHash);
      Employee loginResult = authRepository.login(tendn, hashBytes);
      Employee employee =
          loginResult == null ? null : authRepository.findByManv(loginResult.getManv());
      if (employee == null) {
        throw new BusinessException("Username or password is incorrect.");
      }
      return employee;
    } catch (IllegalArgumentException e) {
      throw new BusinessException("Password hash format is invalid.");
    } catch (DataAccessException e) {
      throw new BusinessException(extractMessage(e));
    }
  }

  public Employee getCurrentEmployee(String manv) {
    try {
      Employee employee = authRepository.findByManv(normalizeCode(manv));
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
    return "Username or password is incorrect.";
  }

  private String normalizeCode(String value) {
    return value == null ? null : value.trim().toUpperCase(Locale.ROOT);
  }
}
