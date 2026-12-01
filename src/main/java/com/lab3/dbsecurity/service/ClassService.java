package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.dto.ClassDto;
import com.lab3.dbsecurity.repository.ClassRepository;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import java.util.List;
import org.springframework.stereotype.Service;

/** Classes owned by the signed-in employee; ownership is enforced by the procedures. */
@Service
public class ClassService {

  private final ClassRepository classes;

  public ClassService(ClassRepository classes) {
    this.classes = classes;
  }

  public List<ClassDto> list(AuthenticatedEmployee actor) {
    return classes.findOwnedBy(actor.manv());
  }

  public void create(AuthenticatedEmployee actor, ClassDto dto) {
    classes.create(actor.manv(), EmployeeService.normalize(dto.getMalop()), dto.getTenlop().trim(), RequestIdFilter.current());
  }

  public void update(AuthenticatedEmployee actor, String malop, ClassDto dto) {
    classes.update(actor.manv(), EmployeeService.normalize(malop), dto.getTenlop().trim(), RequestIdFilter.current());
  }

  public void delete(AuthenticatedEmployee actor, String malop) {
    classes.delete(actor.manv(), EmployeeService.normalize(malop), RequestIdFilter.current());
  }
}
