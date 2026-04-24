package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.dto.EmployeeCreateRequest;
import com.lab3.dbsecurity.model.Employee;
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
public class EmployeeRepository {

  @Autowired private JdbcTemplate jdbc;

  public List<Employee> findAll() {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_SEL_ALL_NHANVIEN")
            .withoutProcedureColumnMetaDataAccess()
            .returningResultSet("employees", (rs, rowNum) -> mapEmployee(rs));

    Map<String, Object> result = call.execute(new MapSqlParameterSource());
    @SuppressWarnings("unchecked")
    List<Employee> employees = (List<Employee>) result.get("employees");
    return employees != null ? employees : List.of();
  }

  public Employee findByManv(String manv) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_SEL_NHANVIEN_BY_MANV")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(new SqlParameter("MANV", Types.NVARCHAR))
            .returningResultSet("employees", (rs, rowNum) -> mapEmployee(rs));

    Map<String, Object> result = call.execute(new MapSqlParameterSource().addValue("MANV", manv));
    @SuppressWarnings("unchecked")
    List<Employee> employees = (List<Employee>) result.get("employees");
    return (employees == null || employees.isEmpty()) ? null : employees.get(0);
  }

  public void insert(EmployeeCreateRequest request, byte[] luongEncrypted, byte[] mkHash) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_INS_PUBLIC_ENCRYPT_NHANVIEN")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MANV", Types.NVARCHAR),
                new SqlParameter("HOTEN", Types.NVARCHAR),
                new SqlParameter("EMAIL", Types.NVARCHAR),
                new SqlParameter("LUONG", Types.VARBINARY),
                new SqlParameter("TENDN", Types.NVARCHAR),
                new SqlParameter("MK", Types.VARBINARY),
                new SqlParameter("PUB", Types.LONGVARCHAR));

    call.execute(
        new MapSqlParameterSource()
            .addValue("MANV", request.getManv())
            .addValue("HOTEN", request.getHoten())
            .addValue("EMAIL", request.getEmail())
            .addValue("LUONG", luongEncrypted)
            .addValue("TENDN", request.getTendn())
            .addValue("MK", mkHash)
            .addValue("PUB", request.getPub()));
  }

  public void updatePublicKey(String manv, String publicKeyPem) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_UPDATE_NHANVIEN_PUBLIC_KEY")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("MANV", Types.NVARCHAR),
                new SqlParameter("PUB", Types.LONGVARCHAR));

    call.execute(
        new MapSqlParameterSource().addValue("MANV", manv).addValue("PUB", publicKeyPem));
  }

  private Employee mapEmployee(java.sql.ResultSet rs) throws java.sql.SQLException {
    return new Employee(
        rs.getString("MANV"),
        rs.getString("HOTEN"),
        rs.getString("EMAIL"),
        BinaryCodec.toBase64(rs.getBytes("LUONG")),
        rs.getString("TENDN"),
        rs.getString("PUBKEY"));
  }
}
