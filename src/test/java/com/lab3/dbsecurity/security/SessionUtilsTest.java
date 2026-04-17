package com.lab3.dbsecurity.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.lab3.dbsecurity.exception.UnauthorizedException;
import com.lab3.dbsecurity.model.Employee;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;

class SessionUtilsTest {

  @Test
  void requireEmployeeShouldThrowWhenSessionDoesNotExist() {
    MockHttpServletRequest request = new MockHttpServletRequest();

    UnauthorizedException exception =
        assertThrows(UnauthorizedException.class, () -> SessionUtils.requireEmployee(request));

    assertEquals("You are not signed in. Please sign in again.", exception.getMessage());
  }

  @Test
  void requireEmployeeShouldReturnEmployeeFromSession() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    MockHttpSession session = new MockHttpSession();
    Employee employee =
        new Employee(
            "NV001",
            "John Carter",
            "john.carter@example.com",
            new BigDecimal("15000000"),
            "johnCarter",
            "NV001");

    session.setAttribute(SessionUtils.SESSION_KEY, employee);
    request.setSession(session);

    Employee actual = SessionUtils.requireEmployee(request);

    assertEquals("NV001", actual.getManv());
    assertEquals("NV001", actual.getPubkey());
  }

  @Test
  void requireEmployeePasswordShouldReturnPasswordFromSession() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    MockHttpSession session = new MockHttpSession();
    session.setAttribute(SessionUtils.SESSION_PASSWORD_KEY, "nv001pass");
    request.setSession(session);

    String actual = SessionUtils.requireEmployeePassword(request);

    assertEquals("nv001pass", actual);
  }
}
