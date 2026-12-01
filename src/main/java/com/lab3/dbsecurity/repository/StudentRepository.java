package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import com.lab3.dbsecurity.dto.StudentDto;
import java.sql.Date;
import java.sql.Types;
import java.time.LocalDate;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class StudentRepository {

  private final Procedures procedures;

  public StudentRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public List<StudentDto> findByClass(String actor, String malop) {
    return procedures.query(
        "USP_STUDENT_LIST",
        (rs, i) -> {
          StudentDto dto = new StudentDto();
          dto.setMasv(rs.getString("MASV"));
          dto.setHoten(rs.getString("HOTEN"));
          String birth = rs.getString("NGAYSINH");
          dto.setNgaysinh(birth == null ? null : LocalDate.parse(birth));
          dto.setDiachi(rs.getString("DIACHI"));
          dto.setMalop(rs.getString("MALOP"));
          dto.setTendn(rs.getString("TENDN"));
          return dto;
        },
        p("ACTOR", Types.VARCHAR, actor),
        p("MALOP", Types.VARCHAR, malop));
  }

  public void create(String actor, StudentDto dto, String argon2Hash, String requestId) {
    procedures.execute(
        "USP_STUDENT_CREATE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MASV", Types.NVARCHAR, dto.getMasv()),
        p("HOTEN", Types.NVARCHAR, dto.getHoten()),
        p("NGAYSINH", Types.DATE, dto.getNgaysinh() == null ? null : Date.valueOf(dto.getNgaysinh())),
        p("DIACHI", Types.NVARCHAR, dto.getDiachi()),
        p("MALOP", Types.VARCHAR, dto.getMalop()),
        p("TENDN", Types.NVARCHAR, dto.getTendn()),
        p("PASSWORD_HASH", Types.VARCHAR, argon2Hash),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void update(String actor, StudentDto dto, String argon2HashOrNull, String requestId) {
    procedures.execute(
        "USP_STUDENT_UPDATE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MASV", Types.NVARCHAR, dto.getMasv()),
        p("MALOP", Types.VARCHAR, dto.getMalop()),
        p("HOTEN", Types.NVARCHAR, dto.getHoten()),
        p("NGAYSINH", Types.DATE, dto.getNgaysinh() == null ? null : Date.valueOf(dto.getNgaysinh())),
        p("DIACHI", Types.NVARCHAR, dto.getDiachi()),
        p("TENDN", Types.NVARCHAR, dto.getTendn()),
        p("PASSWORD_HASH", Types.VARCHAR, argon2HashOrNull),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void delete(String actor, String malop, String masv, String requestId) {
    procedures.execute(
        "USP_STUDENT_DELETE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MALOP", Types.VARCHAR, malop),
        p("MASV", Types.NVARCHAR, masv),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }
}
