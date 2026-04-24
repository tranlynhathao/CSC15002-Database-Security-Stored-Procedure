package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.StudentDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.StudentService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/classes/{malop}/students")
public class StudentController {

  @Autowired private StudentService studentService;

  @GetMapping
  public ResponseEntity<ApiResponse<List<StudentDto>>> list(
      @PathVariable String malop, HttpServletRequest req) {
    String manv = SessionUtils.requireEmployee(req).getManv();
    return ResponseEntity.ok(ApiResponse.success(studentService.getStudentsByClass(malop, manv)));
  }

  @PostMapping
  public ResponseEntity<ApiResponse<Void>> create(
      @PathVariable String malop, @Valid @RequestBody StudentDto dto, HttpServletRequest req) {
    dto.setMalop(malop);
    studentService.addStudent(dto, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Student created successfully."));
  }

  @PutMapping("/{masv}")
  public ResponseEntity<ApiResponse<Void>> update(
      @PathVariable String malop,
      @PathVariable String masv,
      @Valid @RequestBody StudentDto dto,
      HttpServletRequest req) {
    dto.setMasv(masv);
    dto.setMalop(malop);
    studentService.updateStudent(dto, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Student updated successfully."));
  }

  @DeleteMapping("/{masv}")
  public ResponseEntity<ApiResponse<Void>> delete(
      @PathVariable String malop, @PathVariable String masv, HttpServletRequest req) {
    studentService.deleteStudent(malop, masv, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Student deleted successfully."));
  }
}
