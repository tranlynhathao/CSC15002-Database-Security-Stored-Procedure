package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.StudentDto;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.repository.StudentRepository;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class StudentService {

  @Autowired private StudentRepository studentRepository;

  public List<StudentDto> getStudentsByClass(String malop, String manv) {
    if (malop == null || malop.isBlank()) {
      throw new BusinessException("Class ID is required.");
    }
    return studentRepository.findByMalopAndManv(normalizeCode(malop), manv);
  }

  public void addStudent(StudentDto dto, String manv) {
    validateStudent(dto, true);
    sanitizeStudent(dto);
    studentRepository.insert(dto, manv);
  }

  public void updateStudent(StudentDto dto, String manv) {
    validateStudent(dto, false);
    sanitizeStudent(dto);
    studentRepository.update(dto, manv);
  }

  public void deleteStudent(String malop, String masv, String manv) {
    if (malop == null || malop.isBlank()) {
      throw new BusinessException("Class ID is required.");
    }
    if (masv == null || masv.isBlank()) {
      throw new BusinessException("Student ID is required.");
    }
    studentRepository.delete(normalizeCode(malop), normalizeCode(masv), manv);
  }

  private void validateStudent(StudentDto dto, boolean isNew) {
    if (isNew && (dto.getMasv() == null || dto.getMasv().isBlank())) {
      throw new BusinessException("Student ID is required.");
    }
    if (dto.getHoten() == null || dto.getHoten().isBlank()) {
      throw new BusinessException("Full name is required.");
    }
    if (dto.getMalop() == null || dto.getMalop().isBlank()) {
      throw new BusinessException("Class ID is required.");
    }
    if (isNew && (dto.getMatkhau() == null || dto.getMatkhau().isBlank())) {
      throw new BusinessException("Student password is required when creating a new record.");
    }
    if (dto.getMatkhau() != null && !dto.getMatkhau().isBlank() && dto.getMatkhau().length() < 6) {
      throw new BusinessException("Student password must be at least 6 characters long.");
    }
  }

  private void sanitizeStudent(StudentDto dto) {
    dto.setMasv(normalizeCode(dto.getMasv()));
    dto.setMalop(normalizeCode(dto.getMalop()));
    dto.setHoten(dto.getHoten().trim());
    dto.setDiachi(trimToNull(dto.getDiachi()));
    dto.setTendn(trimToNull(dto.getTendn()));
    dto.setMatkhau(trimToNull(dto.getMatkhau()));
  }

  private String normalizeCode(String value) {
    return value.trim().toUpperCase(Locale.ROOT);
  }

  private String trimToNull(String value) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }
}
