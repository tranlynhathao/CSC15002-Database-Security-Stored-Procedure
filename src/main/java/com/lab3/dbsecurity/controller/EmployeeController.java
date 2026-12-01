package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.EmployeeService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/employees")
public class EmployeeController {

  private final EmployeeService employeeService;

  public EmployeeController(EmployeeService employeeService) {
    this.employeeService = employeeService;
  }

  /** Any signed-in employee registers their own key; the target is always the session's employee. */
  @PutMapping("/me/public-key")
  public ApiResponse<Views.SignedValue> registerOwnPublicKey(@Valid @RequestBody Requests.PublicKey body) {
    return ApiResponse.success(
        employeeService.registerOwnPublicKey(CurrentUser.require(), body),
        "Public key registered. Data encrypted to your previous key can no longer be decrypted with the new private key.");
  }

  @GetMapping
  public ApiResponse<List<Views.EmployeeSummary>> list() {
    return ApiResponse.success(employeeService.list(CurrentUser.require()));
  }

  @GetMapping("/{manv}")
  public ApiResponse<Views.EmployeeForAdmin> get(@PathVariable String manv) {
    return ApiResponse.success(employeeService.get(CurrentUser.require(), manv));
  }

  @PostMapping
  public ApiResponse<Void> create(@Valid @RequestBody Requests.CreateEmployee body) {
    employeeService.create(CurrentUser.require(), body);
    return ApiResponse.ok("Employee created. The employee must sign in and register an encryption key before a salary can be stored.");
  }

  @PutMapping("/{manv}/salary")
  public ApiResponse<Void> setSalary(@PathVariable String manv, @Valid @RequestBody Requests.Salary body) {
    employeeService.setSalary(CurrentUser.require(), manv, body);
    return ApiResponse.ok("Salary stored as ciphertext for the employee's registered key.");
  }
}
