package com.lab3.dbsecurity.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.lab3.dbsecurity.exception.UnauthorizedException;
import com.lab3.dbsecurity.model.Employee;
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
            "Andrew Carter",
            "andrew.carter@example.com",
            "ciphertext-base64",
            "andrewCarter",
            "PUBLIC_KEY_VALUE");

    session.setAttribute(SessionUtils.SESSION_KEY, employee);
    request.setSession(session);

    Employee actual = SessionUtils.requireEmployee(request);

    assertEquals("NV001", actual.getManv());
    assertEquals("PUBLIC_KEY_VALUE", actual.getPubkey());
    assertEquals("ciphertext-base64", actual.getLuongEncrypted());
  }
}
