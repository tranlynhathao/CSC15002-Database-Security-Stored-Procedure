package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.EmployeeCreateRequest;
import com.lab3.dbsecurity.dto.EmployeePublicKeyUpdateRequest;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.EmployeeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/employees")
public class EmployeeController {

  @Autowired private EmployeeService employeeService;

  @GetMapping
  public ResponseEntity<ApiResponse<List<Employee>>> list(HttpServletRequest request) {
    SessionUtils.requireEmployee(request);
    return ResponseEntity.ok(ApiResponse.success(employeeService.getAllEmployees()));
  }

  @GetMapping("/{manv}")
  public ResponseEntity<ApiResponse<Employee>> detail(
      @PathVariable String manv, HttpServletRequest request) {
    SessionUtils.requireEmployee(request);
    return ResponseEntity.ok(ApiResponse.success(employeeService.getEmployee(manv)));
  }

  @PostMapping
  public ResponseEntity<ApiResponse<Void>> create(
      @Valid @RequestBody EmployeeCreateRequest request, HttpServletRequest httpRequest) {
    SessionUtils.requireEmployee(httpRequest);
    employeeService.createEmployee(request);
    return ResponseEntity.ok(
        ApiResponse.ok(
            "Employee created successfully. Salary was received as client-encrypted ciphertext and the password was received as a client-generated SHA1 hash."));
  }

  @PutMapping("/{manv}/pubkey")
  public ResponseEntity<ApiResponse<Employee>> regenerateOwnKeyPair(
      @PathVariable String manv,
      @Valid @RequestBody EmployeePublicKeyUpdateRequest request,
      HttpServletRequest httpRequest) {
    Employee signedInEmployee = SessionUtils.requireEmployee(httpRequest);
    Employee updatedEmployee =
        employeeService.regenerateOwnLab04KeyPair(signedInEmployee.getManv(), manv, request);

    HttpSession session = httpRequest.getSession(false);
    if (session != null && signedInEmployee.getManv().equalsIgnoreCase(updatedEmployee.getManv())) {
      session.setAttribute(SessionUtils.SESSION_KEY, updatedEmployee);
    }

    return ResponseEntity.ok(
        ApiResponse.success(
            updatedEmployee,
            "The Lab 04 public key was updated for the signed-in employee. Existing salary/grade ciphertext encrypted with the old key must be re-encrypted if you still need to decrypt it."));
  }
}
