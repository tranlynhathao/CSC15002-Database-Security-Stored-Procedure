package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.dto.StudentDto;
import com.lab3.dbsecurity.exception.ApiException;
import com.lab3.dbsecurity.integrity.IntegrityService;
import com.lab3.dbsecurity.repository.StudentRepository;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import com.lab3.dbsecurity.security.PasswordService;
import java.util.List;
import org.springframework.stereotype.Service;

/** Students of classes the signed-in employee owns; ownership is enforced by the procedures. */
@Service
public class StudentService {

  private final StudentRepository students;
  private final PasswordService passwords;
  private final IntegrityService integrity;

  public StudentService(StudentRepository students, PasswordService passwords, IntegrityService integrity) {
    this.students = students;
    this.passwords = passwords;
    this.integrity = integrity;
  }

  public List<StudentDto> list(AuthenticatedEmployee actor, String malop) {
    return students.findByClass(actor.manv(), EmployeeService.normalize(malop));
  }

  public void create(AuthenticatedEmployee actor, String malop, StudentDto dto) {
    normalize(dto, malop);
    if (dto.getPassword() == null) {
      throw ApiException.badRequest("Password is required for a new student account.");
    }
    passwords.validateNewPassword(dto.getPassword(), dto.getTendn());
    students.create(actor.manv(), dto, passwords.hash(dto.getPassword()), RequestIdFilter.current());
  }

  public void update(AuthenticatedEmployee actor, String malop, String masv, StudentDto dto) {
    dto.setMasv(masv);
    normalize(dto, malop);
    String hash = null;
    if (dto.getPassword() != null) {
      passwords.validateNewPassword(dto.getPassword(), dto.getTendn());
      hash = passwords.hash(dto.getPassword());
    }
    students.update(actor.manv(), dto, hash, RequestIdFilter.current());
  }

  public void delete(AuthenticatedEmployee actor, String malop, String masv) {
    String normalizedMasv = EmployeeService.normalize(masv);
    students.delete(actor.manv(), EmployeeService.normalize(malop), normalizedMasv, RequestIdFilter.current());
    // The procedure deleted the student's grades; drop their checkpoints so they are not reported missing.
    integrity.forgetPrefix(IntegrityService.gradePrefix(normalizedMasv));
  }

  private static void normalize(StudentDto dto, String malop) {
    dto.setMasv(EmployeeService.normalize(dto.getMasv()));
    dto.setMalop(EmployeeService.normalize(malop));
    dto.setHoten(dto.getHoten().trim());
    dto.setTendn(dto.getTendn().trim());
    dto.setDiachi(dto.getDiachi() == null || dto.getDiachi().isBlank() ? null : dto.getDiachi().trim());
    dto.setPassword(dto.getPassword() == null || dto.getPassword().isEmpty() ? null : dto.getPassword());
  }
}
