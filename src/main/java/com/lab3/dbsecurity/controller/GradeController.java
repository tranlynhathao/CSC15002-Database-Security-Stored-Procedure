package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.CurrentUser;
import com.lab3.dbsecurity.service.GradeService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Validated
@RequestMapping("/api/grades")
public class GradeController {

  private final GradeService gradeService;

  public GradeController(GradeService gradeService) {
    this.gradeService = gradeService;
  }

  @GetMapping
  public ApiResponse<List<Views.Grade>> list(
      @RequestParam @Size(max = 20) @Pattern(regexp = "^[A-Za-z0-9_-]+$") String masv) {
    return ApiResponse.success(gradeService.list(CurrentUser.require(), masv));
  }

  @PutMapping
  public ApiResponse<Views.Grade> save(@Valid @RequestBody Requests.Grade body) {
    return ApiResponse.success(gradeService.save(CurrentUser.require(), body), "Grade saved and signed.");
  }
}
