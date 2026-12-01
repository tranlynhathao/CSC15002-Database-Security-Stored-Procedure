package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.CourseDto;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.repository.AuditRepository;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.CourseService;
import java.util.List;
import java.util.Map;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Courses, the administrator's audit view and the anonymous health check.
 *
 * <p>The health check replaces the coursework's unauthenticated /api/db-check, which returned the
 * SQL Server login name and the list of accessible databases. It returns only UP or DOWN.
 */
@RestController
public class OperationsController {

  private final CourseService courseService;
  private final AuditRepository auditRepository;

  public OperationsController(CourseService courseService, AuditRepository auditRepository) {
    this.courseService = courseService;
    this.auditRepository = auditRepository;
  }

  @GetMapping("/api/courses")
  public ApiResponse<List<CourseDto>> courses() {
    return ApiResponse.success(courseService.list());
  }

  @GetMapping("/api/audit")
  @PreAuthorize("hasRole('ADMIN')")
  public ApiResponse<List<Views.AuditEvent>> audit(@RequestParam(defaultValue = "100") int top) {
    return ApiResponse.success(auditRepository.latest(CurrentUser.require().manv(), top));
  }

  @GetMapping("/api/health")
  public ResponseEntity<Map<String, String>> health() {
    try {
      if (auditRepository.ping()) {
        return ResponseEntity.ok(Map.of("status", "UP"));
      }
    } catch (DataAccessException e) {
      // Details are intentionally not returned; the database error is visible in server logs only.
    }
    return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("status", "DOWN"));
  }
}
