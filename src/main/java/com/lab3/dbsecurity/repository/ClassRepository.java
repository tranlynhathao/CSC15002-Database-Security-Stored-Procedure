package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.dto.ClassDto;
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
public class ClassRepository {

  @Autowired private JdbcTemplate jdbc;

  public List<ClassDto> findByManv(String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_GET_CLASSES_BY_MANV")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(new SqlParameter("MANV", Types.NVARCHAR))
            .returningResultSet(
                "classes",
                (rs, rowNum) -> {
                  ClassDto dto = new ClassDto();
                  dto.setMalop(rs.getString("MALOP"));
                  dto.setTenlop(rs.getString("TENLOP"));
                  dto.setManv(rs.getString("MANV"));
                  dto.setSoSinhVien(rs.getInt("SO_SINH_VIEN"));
                  return dto;
                });

    Map<String, Object> result = call.execute(new MapSqlParameterSource("MANV", manv));

    @SuppressWarnings("unchecked")
    List<ClassDto> list = (List<ClassDto>) result.get("classes");
    return list != null ? list : List.of();
  }

  public void insert(String malop, String tenlop, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_INSERT_CLASS")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("TENLOP", Types.NVARCHAR),
                new SqlParameter("MANV", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MALOP", malop)
            .addValue("TENLOP", tenlop)
            .addValue("MANV", manv));
  }

  public void update(String malop, String tenlop, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_UPDATE_CLASS")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("TENLOP", Types.NVARCHAR),
                new SqlParameter("MANV", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MALOP", malop)
            .addValue("TENLOP", tenlop)
            .addValue("MANV", manv));
  }

  public void delete(String malop, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_DELETE_CLASS")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("MANV", Types.NVARCHAR));
    call.execute(new MapSqlParameterSource().addValue("MALOP", malop).addValue("MANV", manv));
  }
}
