package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.ClassDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.ClassService;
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
@RequestMapping("/api/classes")
public class ClassController {

  private final ClassService classService;

  public ClassController(ClassService classService) {
    this.classService = classService;
  }

  @GetMapping
  public ApiResponse<List<ClassDto>> list() {
    return ApiResponse.success(classService.list(CurrentUser.require()));
  }

  @PostMapping
  public ApiResponse<Void> create(@Valid @RequestBody ClassDto dto) {
    classService.create(CurrentUser.require(), dto);
    return ApiResponse.ok("Class created successfully.");
  }

  @PutMapping("/{malop}")
  public ApiResponse<Void> update(@PathVariable String malop, @Valid @RequestBody ClassDto dto) {
    classService.update(CurrentUser.require(), malop, dto);
    return ApiResponse.ok("Class updated successfully.");
  }

  @DeleteMapping("/{malop}")
  public ApiResponse<Void> delete(@PathVariable String malop) {
    classService.delete(CurrentUser.require(), malop);
    return ApiResponse.ok("Class deleted successfully.");
  }
}
