package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.EncryptedGradeRequest;
import com.lab3.dbsecurity.dto.GradeDto;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.repository.GradeRepository;
import com.lab3.dbsecurity.util.BinaryCodec;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class GradeService {

    @Autowired
    private GradeRepository gradeRepository;

    public List<GradeDto> getGradesByStudent(String masv, String manv) {
        if (masv == null || masv.isBlank()) {
            throw new BusinessException("Student ID is required.");
        }
        return gradeRepository.findByMasvAndManv(normalizeCode(masv), manv);
    }

    public void enterEncryptedGrade(EncryptedGradeRequest request, String manv) {
        if (request.getMasv() == null || request.getMasv().isBlank()) {
            throw new BusinessException("Student ID is required.");
        }
        if (request.getMahp() == null || request.getMahp().isBlank()) {
            throw new BusinessException("Course ID is required.");
        }
        if (request.getDiemthiEncrypted() == null || request.getDiemthiEncrypted().isBlank()) {
            throw new BusinessException("Encrypted exam score is required.");
        }

        byte[] encryptedBytes;
        try {
            encryptedBytes = BinaryCodec.fromBase64(request.getDiemthiEncrypted());
        } catch (IllegalArgumentException e) {
            throw new BusinessException("Encrypted exam score format is invalid.");
        }

        if (encryptedBytes == null || encryptedBytes.length == 0) {
            throw new BusinessException("Encrypted exam score is required.");
        }

        gradeRepository.upsertGrade(
            normalizeCode(request.getMasv()), normalizeCode(request.getMahp()), encryptedBytes, manv);
    }

    private String normalizeCode(String value) {
        return value.trim().toUpperCase(Locale.ROOT);
    }
}
