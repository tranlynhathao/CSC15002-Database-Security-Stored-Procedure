package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.LoginRequest;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

  @Autowired private AuthService authService;

  @PostMapping("/login")
  public ResponseEntity<ApiResponse<Employee>> login(
      @Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {

    Employee employee = authService.login(request);

    HttpSession old = httpRequest.getSession(false);
    if (old != null) old.invalidate();

    HttpSession session = httpRequest.getSession(true);
    session.setAttribute(SessionUtils.SESSION_KEY, employee);

    return ResponseEntity.ok(ApiResponse.success(employee, "Sign-in successful."));
  }

  @PostMapping("/logout")
  public ResponseEntity<ApiResponse<Void>> logout(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    if (session != null) session.invalidate();
    return ResponseEntity.ok(ApiResponse.ok("Sign-out successful."));
  }

  @GetMapping("/me")
  public ResponseEntity<ApiResponse<Employee>> me(HttpServletRequest request) {
    Employee sessionEmployee = SessionUtils.requireEmployee(request);
    Employee employee = authService.getCurrentEmployee(sessionEmployee.getManv());
    request.getSession(false).setAttribute(SessionUtils.SESSION_KEY, employee);
    return ResponseEntity.ok(ApiResponse.success(employee));
  }
}
