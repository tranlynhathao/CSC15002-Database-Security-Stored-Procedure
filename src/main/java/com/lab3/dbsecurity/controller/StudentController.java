package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.StudentDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.StudentService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/classes/{malop}/students")
public class StudentController {

  private final StudentService studentService;

  public StudentController(StudentService studentService) {
    this.studentService = studentService;
  }

  @GetMapping
  public ApiResponse<List<StudentDto>> list(@PathVariable String malop) {
    return ApiResponse.success(studentService.list(CurrentUser.require(), malop));
  }

  @PostMapping
  public ApiResponse<Void> create(@PathVariable String malop, @Valid @RequestBody StudentDto dto) {
    studentService.create(CurrentUser.require(), malop, dto);
    return ApiResponse.ok("Student created successfully.");
  }

  @PutMapping("/{masv}")
  public ApiResponse<Void> update(@PathVariable String malop, @PathVariable String masv, @Valid @RequestBody StudentDto dto) {
    studentService.update(CurrentUser.require(), malop, masv, dto);
    return ApiResponse.ok("Student updated successfully.");
  }

  @DeleteMapping("/{masv}")
  public ApiResponse<Void> delete(@PathVariable String malop, @PathVariable String masv) {
    studentService.delete(CurrentUser.require(), malop, masv);
    return ApiResponse.ok("Student deleted successfully.");
  }
}
