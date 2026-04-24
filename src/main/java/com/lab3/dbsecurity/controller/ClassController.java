package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.ClassDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.ClassService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/classes")
public class ClassController {

  @Autowired private ClassService classService;

  @GetMapping
  public ResponseEntity<ApiResponse<List<ClassDto>>> list(HttpServletRequest req) {
    String manv = SessionUtils.requireEmployee(req).getManv();
    return ResponseEntity.ok(ApiResponse.success(classService.getMyClasses(manv)));
  }

  @PostMapping
  public ResponseEntity<ApiResponse<Void>> create(
      @Valid @RequestBody ClassDto dto, HttpServletRequest req) {
    classService.addClass(dto, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Class created successfully."));
  }

  @PutMapping("/{malop}")
  public ResponseEntity<ApiResponse<Void>> update(
      @PathVariable String malop, @Valid @RequestBody ClassDto dto, HttpServletRequest req) {
    dto.setMalop(malop);
    classService.updateClass(dto, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Class updated successfully."));
  }

  @DeleteMapping("/{malop}")
  public ResponseEntity<ApiResponse<Void>> delete(
      @PathVariable String malop, HttpServletRequest req) {
    classService.deleteClass(malop, SessionUtils.requireEmployee(req).getManv());
    return ResponseEntity.ok(ApiResponse.ok("Class deleted successfully."));
  }
}
