package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.dto.GradeDto;
import com.lab3.dbsecurity.model.ApiResponse;
import com.lab3.dbsecurity.security.SessionUtils;
import com.lab3.dbsecurity.service.GradeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/grades")
public class GradeController {

    @Autowired
    private GradeService gradeService;

    @GetMapping
    public ResponseEntity<ApiResponse<List<GradeDto>>> list(
        @RequestParam String masv,
        HttpServletRequest req
    ) {
        String manv = SessionUtils.requireEmployee(req).getManv();
        String mk = SessionUtils.requireEmployeePassword(req);
        return ResponseEntity.ok(
            ApiResponse.success(gradeService.getGradesByStudent(masv, manv, mk))
        );
    }

    @PostMapping
    public ResponseEntity<ApiResponse<Void>> enterGrade(
        @Valid @RequestBody GradeDto dto,
        HttpServletRequest req
    ) {
        String manv = SessionUtils.requireEmployee(req).getManv();
        gradeService.enterGrade(dto, manv);
        return ResponseEntity.ok(
            ApiResponse.ok(
                "Grade saved successfully. The value was encrypted with the public key of employee " +
                    manv +
                    "."
            )
        );
    }

    @PutMapping
    public ResponseEntity<ApiResponse<Void>> editGrade(
        @Valid @RequestBody GradeDto dto,
        HttpServletRequest req
    ) {
        String manv = SessionUtils.requireEmployee(req).getManv();
        gradeService.enterGrade(dto, manv);
        return ResponseEntity.ok(
            ApiResponse.ok(
                "Grade saved successfully. The value was encrypted with the public key of employee " +
                    manv +
                    "."
            )
        );
    }
}
