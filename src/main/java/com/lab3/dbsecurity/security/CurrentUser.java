package com.lab3.dbsecurity.security;

import com.lab3.dbsecurity.exception.ApiException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/** Reads the authenticated employee from Spring Security's context. */
public final class CurrentUser {

  private CurrentUser() {}

  public static AuthenticatedEmployee require() {
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication != null
        && authentication.isAuthenticated()
        && authentication.getPrincipal() instanceof AuthenticatedEmployee employee) {
      return employee;
    }
    throw ApiException.unauthorized("You are not signed in.");
  }
}
