package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.EmployeeCreateRequest;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.exception.NotFoundException;
import com.lab3.dbsecurity.model.Employee;
import com.lab3.dbsecurity.repository.EmployeeRepository;
import com.lab3.dbsecurity.util.BinaryCodec;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class EmployeeService {

  @Autowired private EmployeeRepository employeeRepository;

  public List<Employee> getAllEmployees() {
    return employeeRepository.findAll();
  }

  public Employee getEmployee(String manv) {
    if (manv == null || manv.isBlank()) {
      throw new BusinessException("Employee ID is required.");
    }
    Employee employee = employeeRepository.findByManv(normalizeCode(manv));
    if (employee == null) {
      throw new NotFoundException("Employee does not exist.");
    }
    return employee;
  }

  public void createEmployee(EmployeeCreateRequest request) {
    validate(request);

    byte[] encryptedSalary;
    byte[] passwordHash;
    try {
      encryptedSalary = BinaryCodec.fromBase64(request.getLuongEncrypted());
    } catch (IllegalArgumentException e) {
      throw new BusinessException("Encrypted salary format is invalid.");
    }

    try {
      passwordHash = BinaryCodec.fromHex(request.getMkHash());
    } catch (IllegalArgumentException e) {
      throw new BusinessException("Password hash format is invalid.");
    }

    if (encryptedSalary == null || encryptedSalary.length == 0) {
      throw new BusinessException("Encrypted salary is required.");
    }
    if (passwordHash == null || passwordHash.length == 0) {
      throw new BusinessException("Client-side password hash is required.");
    }

    request.setManv(normalizeCode(request.getManv()));
    request.setHoten(request.getHoten().trim());
    request.setEmail(request.getEmail().trim());
    request.setTendn(request.getTendn().trim());
    request.setPub(request.getPub().trim());

    employeeRepository.insert(request, encryptedSalary, passwordHash);
  }

  private void validate(EmployeeCreateRequest request) {
    if (request.getManv() == null || request.getManv().isBlank()) {
      throw new BusinessException("Employee ID is required.");
    }
    if (request.getHoten() == null || request.getHoten().isBlank()) {
      throw new BusinessException("Full name is required.");
    }
    if (request.getEmail() == null || request.getEmail().isBlank()) {
      throw new BusinessException("Email is required.");
    }
    if (request.getTendn() == null || request.getTendn().isBlank()) {
      throw new BusinessException("Username is required.");
    }
    if (request.getMkHash() == null || request.getMkHash().isBlank()) {
      throw new BusinessException("Client-side password hash is required.");
    }
    if (request.getLuongEncrypted() == null || request.getLuongEncrypted().isBlank()) {
      throw new BusinessException("Encrypted salary is required.");
    }
    if (request.getPub() == null || request.getPub().isBlank()) {
      throw new BusinessException("Public key is required.");
    }
  }

  private String normalizeCode(String value) {
    return value.trim().toUpperCase(Locale.ROOT);
  }
}
