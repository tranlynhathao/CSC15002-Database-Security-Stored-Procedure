package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.model.Employee;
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

  public Employee loginByTendn(String tendn, String matkhau) {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_SEL_PUBLIC_NHANVIEN")
            .withoutProcedureColumnMetaDataAccess()
            .declareParameters(
                new SqlParameter("TENDN", Types.NVARCHAR),
                new SqlParameter("MK", Types.NVARCHAR))
            .returningResultSet(
                "employee",
                (rs, rowNum) -> {
                  Employee employee = new Employee();
                  employee.setManv(rs.getString("MANV"));
                  employee.setHoten(rs.getString("HOTEN"));
                  employee.setEmail(rs.getString("EMAIL"));
                  employee.setLuong(rs.getBigDecimal("LUONGCB"));
                  return employee;
                });

    Map<String, Object> result =
        call.execute(new MapSqlParameterSource().addValue("TENDN", tendn).addValue("MK", matkhau));

    @SuppressWarnings("unchecked")
    List<Employee> employees = (List<Employee>) result.get("employee");
    return (employees != null && !employees.isEmpty()) ? employees.get(0) : null;
  }
}
