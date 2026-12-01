package com.lab3.dbsecurity.security;

import java.io.Serial;
import java.io.Serializable;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * The server-side identity of a signed-in employee. It is created only by a successful
 * password verification and stored in the HTTP session; controllers never accept an employee id
 * or role from the client.
 */
public record AuthenticatedEmployee(String manv, String tendn, Role role) implements Serializable {

  @Serial private static final long serialVersionUID = 1L;

  public enum Role {
    ADMIN,
    STAFF
  }

  public List<GrantedAuthority> authorities() {
    return List.of(new SimpleGrantedAuthority("ROLE_" + role.name()));
  }

  public boolean isAdmin() {
    return role == Role.ADMIN;
  }
}
