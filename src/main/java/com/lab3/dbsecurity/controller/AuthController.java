package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.AuthService;
import com.lab3.dbsecurity.service.EmployeeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

  private final AuthService authService;
  private final EmployeeService employeeService;
  private final SecurityContextRepository securityContextRepository;
  private final CookieCsrfTokenRepository csrfTokenRepository;

  public AuthController(
      AuthService authService,
      EmployeeService employeeService,
      SecurityContextRepository securityContextRepository,
      CookieCsrfTokenRepository csrfTokenRepository) {
    this.authService = authService;
    this.employeeService = employeeService;
    this.securityContextRepository = securityContextRepository;
    this.csrfTokenRepository = csrfTokenRepository;
  }

  @PostMapping("/login")
  public ApiResponse<Views.Me> login(
      @Valid @RequestBody Requests.Login body, HttpServletRequest request, HttpServletResponse response) {
    AuthenticatedEmployee principal = authService.login(body, request.getRemoteAddr());

    // Session fixation: discard any pre-authentication session and issue a new id.
    HttpSession previous = request.getSession(false);
    if (previous != null) {
      previous.invalidate();
    }
    request.getSession(true);

    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(
        UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.authorities()));
    SecurityContextHolder.setContext(context);
    securityContextRepository.saveContext(context, request, response);

    // A new CSRF token for the authenticated session.
    csrfTokenRepository.saveToken(null, request, response);
    csrfTokenRepository.saveToken(csrfTokenRepository.generateToken(request), request, response);

    return ApiResponse.success(employeeService.me(principal), "Sign-in successful.");
  }

  @PostMapping("/logout")
  public ApiResponse<Void> logout(HttpServletRequest request, HttpServletResponse response) {
    HttpSession session = request.getSession(false);
    if (session != null) {
      session.invalidate();
    }
    SecurityContextHolder.clearContext();
    csrfTokenRepository.saveToken(null, request, response);
    return ApiResponse.ok("Sign-out successful.");
  }

  @GetMapping("/me")
  public ApiResponse<Views.Me> me() {
    return ApiResponse.success(employeeService.me(CurrentUser.require()));
  }

  @PostMapping("/password")
  public ApiResponse<Void> changePassword(@Valid @RequestBody Requests.ChangePassword body, HttpServletRequest request) {
    authService.changePassword(CurrentUser.require(), body, request.getRemoteAddr());
    return ApiResponse.ok("Password changed.");
  }
}
