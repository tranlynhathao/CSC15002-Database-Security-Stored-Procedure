package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.ClassDto;
import com.lab3.dbsecurity.exception.BusinessException;
import com.lab3.dbsecurity.repository.ClassRepository;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class ClassService {

  @Autowired private ClassRepository classRepository;

  public List<ClassDto> getMyClasses(String manv) {
    return classRepository.findByManv(manv);
  }

  public void addClass(ClassDto dto, String manv) {
    validateClass(dto);
    classRepository.insert(normalizeCode(dto.getMalop()), dto.getTenlop().trim(), manv);
  }

  public void updateClass(ClassDto dto, String manv) {
    validateClass(dto);
    classRepository.update(normalizeCode(dto.getMalop()), dto.getTenlop().trim(), manv);
  }

  public void deleteClass(String malop, String manv) {
    if (malop == null || malop.isBlank()) {
      throw new BusinessException("Class ID is required.");
    }
    classRepository.delete(normalizeCode(malop), manv);
  }

  private void validateClass(ClassDto dto) {
    if (dto.getMalop() == null || dto.getMalop().isBlank()) {
      throw new BusinessException("Class ID is required.");
    }
    if (dto.getTenlop() == null || dto.getTenlop().isBlank()) {
      throw new BusinessException("Class name is required.");
    }
  }

  private String normalizeCode(String value) {
    return value.trim().toUpperCase(Locale.ROOT);
  }
}
