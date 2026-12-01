package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class GradeRepository {

  public record GradeRow(
      String masv, String mahp, String tenhp, byte[] ciphertext, int version, String kid, byte[] signature,
      String updatedBy, LocalDateTime updatedAt) {}

  private final Procedures procedures;

  public GradeRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public List<GradeRow> findByStudent(String actor, String masv) {
    return procedures.query(
        "USP_GRADE_LIST",
        (rs, i) -> {
          Timestamp updated = rs.getTimestamp("UPDATED_AT");
          return new GradeRow(
              rs.getString("MASV"), rs.getString("MAHP"), rs.getString("TENHP"), rs.getBytes("DIEMTHI"),
              rs.getInt("VERSION"), rs.getString("SIG_KID"), rs.getBytes("SIG"), rs.getString("UPDATED_BY"),
              updated == null ? null : updated.toLocalDateTime());
        },
        p("ACTOR", Types.VARCHAR, actor),
        p("MASV", Types.NVARCHAR, masv));
  }

  public int currentVersion(String actor, String masv, String mahp) {
    return procedures
        .queryOne(
            "USP_GRADE_GET_VERSION",
            (rs, i) -> rs.getInt("CURRENT_VERSION"),
            p("ACTOR", Types.VARCHAR, actor),
            p("MASV", Types.NVARCHAR, masv),
            p("MAHP", Types.VARCHAR, mahp))
        .orElse(0);
  }

  public void upsert(
      String actor, String masv, String mahp, byte[] ciphertext, int expectedVersion, int newVersion, String kid,
      byte[] signature, String requestId) {
    procedures.execute(
        "USP_GRADE_UPSERT",
        p("ACTOR", Types.VARCHAR, actor),
        p("MASV", Types.NVARCHAR, masv),
        p("MAHP", Types.VARCHAR, mahp),
        p("DIEMTHI", Types.VARBINARY, ciphertext),
        p("EXPECTED_VERSION", Types.INTEGER, expectedVersion),
        p("NEW_VERSION", Types.INTEGER, newVersion),
        p("SIG_KID", Types.VARCHAR, kid),
        p("SIG", Types.VARBINARY, signature),
        p("REQUEST_ID", Types.VARCHAR, requestId));
  }
}
