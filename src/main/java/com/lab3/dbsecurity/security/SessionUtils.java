package com.lab3.dbsecurity.security;

import com.lab3.dbsecurity.exception.UnauthorizedException;
import com.lab3.dbsecurity.model.Employee;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

public final class SessionUtils {

  public static final String SESSION_KEY = "CURRENT_EMPLOYEE";
  public static final String SESSION_PASSWORD_KEY = "CURRENT_EMPLOYEE_MK";

  private SessionUtils() {}

  public static Employee requireEmployee(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    if (session == null) {
      throw new UnauthorizedException("You are not signed in. Please sign in again.");
    }

    Object value = session.getAttribute(SESSION_KEY);
    if (!(value instanceof Employee employee)) {
      throw new UnauthorizedException("The current session is invalid. Please sign in again.");
    }

    return employee;
  }

  public static String requireEmployeePassword(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    if (session == null) {
      throw new UnauthorizedException("You are not signed in. Please sign in again.");
    }

    Object value = session.getAttribute(SESSION_PASSWORD_KEY);
    if (!(value instanceof String password) || password.isBlank()) {
      throw new UnauthorizedException("The current session can no longer decrypt employee-protected data. Please sign in again.");
    }

    return password;
  }
}
