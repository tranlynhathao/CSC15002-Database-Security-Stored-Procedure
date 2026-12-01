package com.lab3.dbsecurity.web;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.lab3.dbsecurity.config.SecurityConfig;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.exception.ApiException;
import com.lab3.dbsecurity.repository.AuditRepository;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import com.lab3.dbsecurity.security.AuthenticatedEmployee.Role;
import com.lab3.dbsecurity.service.AuthService;
import com.lab3.dbsecurity.service.ClassService;
import com.lab3.dbsecurity.service.CourseService;
import com.lab3.dbsecurity.service.EmployeeService;
import com.lab3.dbsecurity.service.GradeService;
import com.lab3.dbsecurity.service.StudentService;
import java.sql.SQLException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.UncategorizedSQLException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

// csrf() replaces the CSRF repository on the shared filter; discard the context afterwards so other
// test classes reusing a cached context see the real repository (failed on CI when run first).
@WebMvcTest
@Import(SecurityConfig.class)
@org.springframework.test.annotation.DirtiesContext
class WebSecurityTest {

  @Autowired MockMvc mvc;
  @MockitoBean AuthService authService;
  @MockitoBean EmployeeService employeeService;
  @MockitoBean ClassService classService;
  @MockitoBean StudentService studentService;
  @MockitoBean GradeService gradeService;
  @MockitoBean CourseService courseService;
  @MockitoBean AuditRepository auditRepository;

  static Authentication as(Role role) {
    AuthenticatedEmployee principal = new AuthenticatedEmployee(role == Role.ADMIN ? "NV000" : "NV100", "user", role);
    return UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.authorities());
  }

  @Test
  void securityHeadersAreSetOnPages() throws Exception {
    mvc.perform(get("/login.html"))
        .andExpect(header().string("Content-Security-Policy", SecurityConfig.CONTENT_SECURITY_POLICY))
        .andExpect(header().string("X-Content-Type-Options", "nosniff"))
        .andExpect(header().string("X-Frame-Options", "DENY"))
        .andExpect(header().string("Referrer-Policy", "no-referrer"))
        .andExpect(header().string("Cross-Origin-Opener-Policy", "same-origin"))
        .andExpect(header().exists("Permissions-Policy"))
        .andExpect(header().doesNotExist("Strict-Transport-Security"));
  }

  @Test
  void cspHasNoUnsafeDirectives() {
    org.assertj.core.api.Assertions.assertThat(SecurityConfig.CONTENT_SECURITY_POLICY)
        .doesNotContain("unsafe-inline")
        .doesNotContain("unsafe-eval")
        .contains("frame-ancestors 'none'")
        .contains("object-src 'none'");
  }

  @Test
  void hstsIsSentOnlyOverHttps() throws Exception {
    mvc.perform(get("/login.html").secure(true))
        .andExpect(header().string("Strict-Transport-Security", "max-age=31536000 ; includeSubDomains"));
  }

  @Test
  void stateChangingRequestsRequireCsrfToken() throws Exception {
    mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content("{\"tendn\":\"a\",\"password\":\"b\"}"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.message").value("Invalid or missing CSRF token. Reload the page and try again."));
    mvc.perform(put("/api/grades").with(authentication(as(Role.STAFF))).contentType(MediaType.APPLICATION_JSON).content("{}"))
        .andExpect(status().isForbidden());
  }

  @Test
  void anonymousRequestsToApiAreRejected() throws Exception {
    mvc.perform(get("/api/classes")).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.success").value(false));
    mvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
  }

  @Test
  void removedDatabaseDiagnosticsEndpointIsNotReachable() throws Exception {
    mvc.perform(get("/api/db-check")).andExpect(status().isUnauthorized());
    mvc.perform(get("/api/db-check").with(authentication(as(Role.ADMIN)))).andExpect(status().isNotFound());
  }

  @Test
  void healthIsAnonymousAndMinimal() throws Exception {
    when(auditRepository.ping()).thenReturn(true);
    mvc.perform(get("/api/health")).andExpect(status().isOk()).andExpect(content().json("{\"status\":\"UP\"}", true));
    org.mockito.Mockito.doThrow(new UncategorizedSQLException("ping", "x", new SQLException("Login failed for user 'dbsec_app'"))).when(auditRepository).ping();
    mvc.perform(get("/api/health"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(content().json("{\"status\":\"DOWN\"}", true));
  }

  @Test
  void staffCannotUseEmployeeManagementOrAudit() throws Exception {
    mvc.perform(get("/api/employees").with(authentication(as(Role.STAFF)))).andExpect(status().isForbidden());
    mvc.perform(get("/api/employees/NV000").with(authentication(as(Role.STAFF)))).andExpect(status().isForbidden());
    mvc.perform(post("/api/employees").with(authentication(as(Role.STAFF))).with(csrf())
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"manv\":\"NV9\",\"hoten\":\"X\",\"email\":\"x@example.test\",\"tendn\":\"x\",\"role\":\"ADMIN\",\"initialPassword\":\"long enough password\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(put("/api/employees/NV100/salary").with(authentication(as(Role.STAFF))).with(csrf())
            .contentType(MediaType.APPLICATION_JSON).content("{\"luongEncrypted\":\"AAAA\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(get("/api/audit").with(authentication(as(Role.STAFF)))).andExpect(status().isForbidden());
  }

  @Test
  void staffCanRegisterOwnKeyAndAdminCanManageEmployees() throws Exception {
    when(employeeService.registerOwnPublicKey(any(), any())).thenReturn(new Views.SignedValue("pem", 1, null));
    mvc.perform(put("/api/employees/me/public-key").with(authentication(as(Role.STAFF))).with(csrf())
            .contentType(MediaType.APPLICATION_JSON).content("{\"publicKeyPem\":\"pem\"}"))
        .andExpect(status().isOk());
    when(employeeService.list(any())).thenReturn(List.of());
    mvc.perform(get("/api/employees").with(authentication(as(Role.ADMIN)))).andExpect(status().isOk());
  }

  @Test
  void failedLoginResponseIsGeneric() throws Exception {
    when(authService.login(any(), any())).thenThrow(ApiException.unauthorized(AuthService.GENERIC_FAILURE));
    mvc.perform(post("/api/auth/login").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"tendn\":\"ghost\",\"password\":\"whatever\"}"))
        .andExpect(status().isUnauthorized())
        .andExpect(content().json("{\"success\":false,\"data\":null,\"message\":\"Invalid username or password.\"}", true));
  }

  @Test
  void databaseInternalsAreNotReturnedToClients() throws Exception {
    SQLException internal = new SQLException(
        "Violation of UNIQUE KEY constraint 'UQ_SINHVIEN_TENDN'. Cannot insert duplicate key in object 'dbo.SINHVIEN'. The duplicate key value is (<img src=x>).",
        "23000", 2627);
    org.mockito.Mockito.doThrow(new DataIntegrityViolationException("x", internal)).when(classService).list(any());
    mvc.perform(get("/api/classes").with(authentication(as(Role.STAFF))))
        .andExpect(status().isInternalServerError())
        .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.startsWith("A database error occurred.")))
        .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("UQ_SINHVIEN"))))
        .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("<img"))));

    SQLException business = new SQLException("You do not have access to this class.", "S0001", 50403);
    org.mockito.Mockito.doThrow(new UncategorizedSQLException("x", "x", business)).when(classService).list(any());
    mvc.perform(get("/api/classes").with(authentication(as(Role.STAFF))))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.message").value("You do not have access to this class."));
  }

  @Test
  void requestIdIsReturnedAndUnsafeIncomingIdsAreReplaced() throws Exception {
    mvc.perform(get("/login.html").header("X-Request-ID", "evil\r\nInjected: 1"))
        .andExpect(header().string("X-Request-ID", org.hamcrest.Matchers.matchesPattern("^[0-9a-f-]{36}$")));
  }
}
