package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.audit.AuditService;
import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.dto.Requests;
import com.lab3.dbsecurity.dto.Views;
import com.lab3.dbsecurity.integrity.IntegrityService;
import com.lab3.dbsecurity.integrity.IntegrityStatus;
import com.lab3.dbsecurity.repository.GradeRepository;
import com.lab3.dbsecurity.repository.GradeRepository.GradeRow;
import com.lab3.dbsecurity.security.AuthenticatedEmployee;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Grades are encrypted in the lecturer's browser and signed here after the ownership check, so a
 * database administrator can neither read nor silently replace them.
 */
@Service
public class GradeService {

  private final GradeRepository grades;
  private final EmployeeService employees;
  private final IntegrityService integrity;
  private final AuditService audit;

  public GradeService(GradeRepository grades, EmployeeService employees, IntegrityService integrity, AuditService audit) {
    this.grades = grades;
    this.employees = employees;
    this.integrity = integrity;
    this.audit = audit;
  }

  public List<Views.Grade> list(AuthenticatedEmployee actor, String masvInput) {
    String masv = EmployeeService.normalize(masvInput);
    List<GradeRow> rows = grades.findByStudent(actor.manv(), masv);
    List<Views.Grade> result = new ArrayList<>();
    Set<String> present = new HashSet<>();
    for (GradeRow row : rows) {
      present.add(IntegrityService.gradeKey(row.masv(), row.mahp()));
      IntegrityStatus status =
          integrity.verifyGrade(row.masv(), row.mahp(), row.version(), row.updatedBy(), row.ciphertext(), row.kid(), row.signature());
      if (!status.trusted()) {
        audit.record(
            actor.manv(), "INTEGRITY.GRADE_VERIFY", "GRADE", row.masv() + "/" + row.mahp(), AuditService.Outcome.FAILURE,
            "status=" + status + ";version=" + row.version());
      }
      result.add(
          new Views.Grade(
              row.masv(), row.mahp(), row.tenhp(),
              status.trusted() ? Base64.getEncoder().encodeToString(row.ciphertext()) : null,
              row.version(), row.updatedBy(), row.updatedAt(), status));
    }
    // A grade the checkpoint knows about but the database no longer returns was deleted outside the application.
    for (Map.Entry<String, Integer> checkpoint : integrity.checkpointsWithPrefix(IntegrityService.gradePrefix(masv)).entrySet()) {
      if (!present.contains(checkpoint.getKey())) {
        String mahp = checkpoint.getKey().substring(checkpoint.getKey().lastIndexOf('/') + 1);
        audit.record(
            actor.manv(), "INTEGRITY.GRADE_VERIFY", "GRADE", masv + "/" + mahp, AuditService.Outcome.FAILURE,
            "status=MISSING;checkpoint_version=" + checkpoint.getValue());
        result.add(new Views.Grade(masv, mahp, null, null, checkpoint.getValue(), null, null, IntegrityStatus.MISSING));
      }
    }
    return result;
  }

  public Views.Grade save(AuthenticatedEmployee actor, Requests.Grade request) {
    String masv = EmployeeService.normalize(request.masv());
    String mahp = EmployeeService.normalize(request.mahp());
    String publicKey = employees.verifiedOwnPublicKey(actor);
    byte[] ciphertext = EmployeeService.decodeCiphertext(request.diemthiEncrypted(), RsaPublicKeys.ciphertextLength(publicKey));

    // Ownership is checked by the procedure before any version is returned.
    int current = grades.currentVersion(actor.manv(), masv, mahp);
    String key = IntegrityService.gradeKey(masv, mahp);
    int next = integrity.nextVersion(key, current, actor.manv());
    IntegrityService.Signed signed = integrity.signGrade(masv, mahp, next, actor.manv(), ciphertext);
    grades.upsert(actor.manv(), masv, mahp, ciphertext, current, next, signed.kid(), signed.signature(), RequestIdFilter.current());
    integrity.checkpoint(key, next);
    return new Views.Grade(
        masv, mahp, null, Base64.getEncoder().encodeToString(ciphertext), next, actor.manv(), null, IntegrityStatus.VERIFIED);
  }
}
