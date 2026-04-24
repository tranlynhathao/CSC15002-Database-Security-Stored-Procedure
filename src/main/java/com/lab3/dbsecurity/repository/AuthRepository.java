package com.lab3.dbsecurity.repository;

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
public class AuthRepository {

  @Autowired private JdbcTemplate jdbc;

  public Employee login(String tendn, byte[] matkhauHash) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_SEL_PUBLIC_ENCRYPT_NHANVIEN")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("TENDN", Types.NVARCHAR), new SqlParameter("MK", Types.VARBINARY))
            .returningResultSet(
                "emp",
                (rs, rowNum) ->
                    new Employee(
                        rs.getString("MANV"),
                        rs.getString("HOTEN"),
                        rs.getString("EMAIL"),
                        BinaryCodec.toBase64(rs.getBytes("LUONG")),
                        null,
                        null));

    Map<String, Object> result =
        call.execute(new MapSqlParameterSource().addValue("TENDN", tendn).addValue("MK", matkhauHash));

    @SuppressWarnings("unchecked")
    List<Employee> employees = (List<Employee>) result.get("emp");
    return (employees != null && !employees.isEmpty()) ? employees.get(0) : null;
  }

  public Employee findByManv(String manv) {
    return executeEmployeeLookup(
        "SP_SEL_NHANVIEN_BY_MANV", new MapSqlParameterSource().addValue("MANV", manv));
  }

  private Employee executeEmployeeLookup(String procedureName, MapSqlParameterSource params) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName(procedureName)
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(resolveParameters(procedureName))
            .returningResultSet(
                "emp",
                (rs, rowNum) ->
                    new Employee(
                        rs.getString("MANV"),
                        rs.getString("HOTEN"),
                        rs.getString("EMAIL"),
                        BinaryCodec.toBase64(rs.getBytes("LUONG")),
                        rs.getString("TENDN"),
                        rs.getString("PUBKEY")));

    Map<String, Object> result = call.execute(params);

    @SuppressWarnings("unchecked")
    List<Employee> employees = (List<Employee>) result.get("emp");
    return (employees != null && !employees.isEmpty()) ? employees.get(0) : null;
  }

  private SqlParameter[] resolveParameters(String procedureName) {
    return new SqlParameter[] {new SqlParameter("MANV", Types.NVARCHAR)};
  }
}
