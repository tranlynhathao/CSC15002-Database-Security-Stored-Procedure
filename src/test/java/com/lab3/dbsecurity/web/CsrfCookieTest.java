package com.lab3.dbsecurity.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;

import com.lab3.dbsecurity.config.SecurityConfig;
import com.lab3.dbsecurity.repository.AuditRepository;
import com.lab3.dbsecurity.service.AuthService;
import com.lab3.dbsecurity.service.ClassService;
import com.lab3.dbsecurity.service.CourseService;
import com.lab3.dbsecurity.service.EmployeeService;
import com.lab3.dbsecurity.service.GradeService;
import com.lab3.dbsecurity.service.StudentService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Kept separate from WebSecurityTest: Spring Security's csrf() test post-processor swaps the CSRF
 * repository on the shared filter, which would hide the real cookie repository from these checks.
 */
@WebMvcTest
@Import(SecurityConfig.class)
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.BEFORE_CLASS)
class CsrfCookieTest {

  @Autowired MockMvc mvc;
  @MockitoBean AuthService authService;
  @MockitoBean EmployeeService employeeService;
  @MockitoBean ClassService classService;
  @MockitoBean StudentService studentService;
  @MockitoBean GradeService gradeService;
  @MockitoBean CourseService courseService;
  @MockitoBean AuditRepository auditRepository;

  @Test
  void pageLoadIssuesAStrictSecureCsrfCookieReadableByPageScripts() throws Exception {
    mvc.perform(get("/login.html"))
        .andExpect(cookie().exists("XSRF-TOKEN"))
        .andExpect(cookie().httpOnly("XSRF-TOKEN", false))
        .andExpect(cookie().secure("XSRF-TOKEN", true))
        .andExpect(cookie().path("XSRF-TOKEN", "/"))
        .andExpect(cookie().attribute("XSRF-TOKEN", "SameSite", "Strict"));
  }
}
