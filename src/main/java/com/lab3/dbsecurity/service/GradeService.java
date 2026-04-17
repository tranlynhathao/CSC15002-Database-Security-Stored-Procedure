package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.GradeDto;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.repository.GradeRepository;
import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class GradeService {

    @Autowired
    private GradeRepository gradeRepository;

    public List<GradeDto> getGradesByStudent(String masv, String manv, String mk) {
        if (masv == null || masv.isBlank()) {
            throw new BusinessException("Student ID is required.");
        }
        if (mk == null || mk.isBlank()) {
            throw new BusinessException("The current employee session can no longer decrypt grades.");
        }
        return gradeRepository.findByMasvAndManv(normalizeCode(masv), manv, mk);
    }

    public void enterGrade(GradeDto dto, String manv) {
        if (dto.getMasv() == null || dto.getMasv().isBlank()) {
            throw new BusinessException("Student ID is required.");
        }
        if (dto.getMahp() == null || dto.getMahp().isBlank()) {
            throw new BusinessException("Course ID is required.");
        }
        if (dto.getDiemthi() == null) {
            throw new BusinessException("Exam score is required.");
        }
        if (
            dto.getDiemthi().compareTo(BigDecimal.ZERO) < 0 ||
            dto.getDiemthi().compareTo(BigDecimal.TEN) > 0
        ) {
            throw new BusinessException("Exam score must be between 0 and 10.");
        }

        gradeRepository.upsertGrade(
            normalizeCode(dto.getMasv()),
            normalizeCode(dto.getMahp()),
            dto.getDiemthi(),
            manv
        );
    }

    private String normalizeCode(String value) {
        return value.trim().toUpperCase(Locale.ROOT);
    }
}
