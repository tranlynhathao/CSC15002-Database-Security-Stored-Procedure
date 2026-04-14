package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.dto.GradeDto;
import com.lab3.dbsecurity.util.BinaryCodec;
import java.sql.Types;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.SqlParameter;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.simple.SimpleJdbcCall;
import org.springframework.stereotype.Repository;

@Repository
public class GradeRepository {

  @Autowired private JdbcTemplate jdbc;

  public List<GradeDto> findByMasvAndManv(String masv, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_GET_GRADES_BY_MASV")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MASV", Types.NVARCHAR),
                new SqlParameter("MANV_QL", Types.NVARCHAR))
            .returningResultSet(
                "grades",
                (rs, rowNum) -> {
                  GradeDto dto = new GradeDto();
                  dto.setMasv(rs.getString("MASV"));
                  dto.setMahp(rs.getString("MAHP"));
                  dto.setTenhp(rs.getString("TENHP"));
                  dto.setDiemthiEncrypted(BinaryCodec.toBase64(rs.getBytes("DIEMTHI")));
                  return dto;
                });

    Map<String, Object> result =
        call.execute(new MapSqlParameterSource().addValue("MASV", masv).addValue("MANV_QL", manv));

    @SuppressWarnings("unchecked")
    List<GradeDto> list = (List<GradeDto>) result.get("grades");
    return list != null ? list : List.of();
  }

  public void upsertGrade(String masv, String mahp, byte[] diemthiEncrypted, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_UPSERT_GRADE")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MASV", Types.NVARCHAR),
                new SqlParameter("MAHP", Types.NVARCHAR),
                new SqlParameter("DIEMTHI", Types.VARBINARY),
                new SqlParameter("MANV_QL", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MASV", masv)
            .addValue("MAHP", mahp)
            .addValue("DIEMTHI", diemthiEncrypted)
            .addValue("MANV_QL", manv));
  }
}
