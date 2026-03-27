package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.CourseDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.service.CourseService;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/courses")
public class CourseController {

  @Autowired private CourseService courseService;

  @GetMapping
  public ResponseEntity<ApiResponse<List<CourseDto>>> list() {
    return ResponseEntity.ok(ApiResponse.success(courseService.getAllCourses()));
  }
}
