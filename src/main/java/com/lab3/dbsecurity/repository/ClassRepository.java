package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import com.lab3.dbsecurity.dto.ClassDto;
import java.sql.Types;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class ClassRepository {

  private final Procedures procedures;

  public ClassRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public List<ClassDto> findOwnedBy(String actor) {
    return procedures.query(
        "USP_CLASS_LIST",
        (rs, i) -> {
          ClassDto dto = new ClassDto();
          dto.setMalop(rs.getString("MALOP"));
          dto.setTenlop(rs.getString("TENLOP"));
          dto.setManv(rs.getString("MANV"));
          dto.setSoSinhVien(rs.getInt("SO_SINH_VIEN"));
          return dto;
        },
        p("ACTOR", Types.VARCHAR, actor));
  }

  public void create(String actor, String malop, String tenlop, String requestId) {
    procedures.execute(
        "USP_CLASS_CREATE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MALOP", Types.VARCHAR, malop),
        p("TENLOP", Types.NVARCHAR, tenlop),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void update(String actor, String malop, String tenlop, String requestId) {
    procedures.execute(
        "USP_CLASS_UPDATE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MALOP", Types.VARCHAR, malop),
        p("TENLOP", Types.NVARCHAR, tenlop),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }

  public void delete(String actor, String malop, String requestId) {
    procedures.execute(
        "USP_CLASS_DELETE",
        p("ACTOR", Types.VARCHAR, actor),
        p("MALOP", Types.VARCHAR, malop),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }
}
