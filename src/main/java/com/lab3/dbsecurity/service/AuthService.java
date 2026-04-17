package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.LoginRequest;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.repository.AuthRepository;
import java.sql.SQLException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

  @Autowired private AuthRepository authRepository;

  public Employee login(LoginRequest request) {
    String tendn = request.getTendn() == null ? "" : request.getTendn().trim();
    String matkhau = request.getMatkhau() == null ? "" : request.getMatkhau();

    if (tendn.isBlank()) {
      throw new BusinessException("Username is required.");
    }
    if (matkhau.isBlank()) {
      throw new BusinessException("Password is required.");
    }

    try {
      Employee employee = authRepository.loginByTendn(tendn, matkhau);
      if (employee == null) {
        throw new BusinessException("Username or password is incorrect.");
      }

      employee.setTendn(tendn);
      employee.setPubkey(employee.getManv());
      return employee;
    } catch (DataAccessException e) {
      throw new BusinessException(extractMessage(e));
    }
  }

  private String extractMessage(DataAccessException e) {
    Throwable cause = e;
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    if (cause instanceof SQLException sqlEx) {
      String msg = sqlEx.getMessage();
      if (msg != null) {
        int nl = msg.indexOf('\n');
        return (nl > 0 ? msg.substring(0, nl) : msg).trim();
      }
    }
    return "Username or password is incorrect.";
  }
}
