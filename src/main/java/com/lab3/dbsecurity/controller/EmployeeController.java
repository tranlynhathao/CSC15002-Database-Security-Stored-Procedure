package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.EmployeeCreateRequest;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.EmployeeService;
import jakarta.servlet.http.HttpServletRequest;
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
}
