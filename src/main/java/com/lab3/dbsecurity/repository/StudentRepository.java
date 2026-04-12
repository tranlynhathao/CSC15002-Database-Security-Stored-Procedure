package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.dto.StudentDto;
import java.sql.Types;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.SqlParameter;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.simple.SimpleJdbcCall;
import org.springframework.stereotype.Repository;

@Repository
public class StudentRepository {

  @Autowired private JdbcTemplate jdbc;

  public List<StudentDto> findByMalopAndManv(String malop, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_GET_STUDENTS_BY_MALOP")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MALOP", Types.NVARCHAR), new SqlParameter("MANV", Types.NVARCHAR))
            .returningResultSet(
                "students",
                (rs, rowNum) -> {
                  StudentDto dto = new StudentDto();
                  dto.setMasv(rs.getString("MASV"));
                  dto.setHoten(rs.getString("HOTEN"));
                  String ngaysinh = rs.getString("NGAYSINH");
                  dto.setNgaysinh(ngaysinh == null ? null : LocalDate.parse(ngaysinh));
                  dto.setDiachi(rs.getString("DIACHI"));
                  dto.setMalop(rs.getString("MALOP"));
                  dto.setTendn(rs.getString("TENDN"));
                  return dto;
                });

    Map<String, Object> result =
        call.execute(new MapSqlParameterSource().addValue("MALOP", malop).addValue("MANV", manv));

    @SuppressWarnings("unchecked")
    List<StudentDto> list = (List<StudentDto>) result.get("students");
    return list != null ? list : List.of();
  }

  public void insert(StudentDto dto, byte[] matkhauHash, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_INSERT_STUDENT")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MASV", Types.NVARCHAR),
                new SqlParameter("HOTEN", Types.NVARCHAR),
                new SqlParameter("NGAYSINH", Types.DATE),
                new SqlParameter("DIACHI", Types.NVARCHAR),
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("TENDN", Types.NVARCHAR),
                new SqlParameter("MATKHAU", Types.VARBINARY),
                new SqlParameter("MANV_QL", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MASV", dto.getMasv())
            .addValue("HOTEN", dto.getHoten())
            .addValue("NGAYSINH", dto.getNgaysinh())
            .addValue("DIACHI", dto.getDiachi())
            .addValue("MALOP", dto.getMalop())
            .addValue("TENDN", dto.getTendn())
            .addValue("MATKHAU", matkhauHash)
            .addValue("MANV_QL", manv));
  }

  public void update(StudentDto dto, byte[] matkhauHash, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_UPDATE_STUDENT")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MASV", Types.NVARCHAR),
                new SqlParameter("HOTEN", Types.NVARCHAR),
                new SqlParameter("NGAYSINH", Types.DATE),
                new SqlParameter("DIACHI", Types.NVARCHAR),
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("TENDN", Types.NVARCHAR),
                new SqlParameter("MATKHAU", Types.VARBINARY),
                new SqlParameter("MANV_QL", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MASV", dto.getMasv())
            .addValue("HOTEN", dto.getHoten())
            .addValue("NGAYSINH", dto.getNgaysinh())
            .addValue("DIACHI", dto.getDiachi())
            .addValue("MALOP", dto.getMalop())
            .addValue("TENDN", dto.getTendn())
            .addValue("MATKHAU", matkhauHash)
            .addValue("MANV_QL", manv));
  }

  public void delete(String malop, String masv, String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_DELETE_STUDENT")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MALOP", Types.NVARCHAR),
                new SqlParameter("MASV", Types.NVARCHAR),
                new SqlParameter("MANV_QL", Types.NVARCHAR));
    call.execute(
        new MapSqlParameterSource()
            .addValue("MALOP", malop)
            .addValue("MASV", masv)
            .addValue("MANV_QL", manv));
  }
}
