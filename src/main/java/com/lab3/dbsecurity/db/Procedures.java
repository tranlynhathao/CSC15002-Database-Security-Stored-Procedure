package com.lab3.dbsecurity.db;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.SqlParameter;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.simple.SimpleJdbcCall;
import org.springframework.stereotype.Component;

/**
 * The only path from the application to SQL Server. Every call is a stored procedure with
 * explicitly declared, typed parameters: there is no dynamic SQL and no metadata lookup, so the
 * runtime principal needs EXECUTE on approved procedures and nothing else.
 */
@Component
public class Procedures {

  public record Param(String name, int sqlType, Object value) {}

  public static Param p(String name, int sqlType, Object value) {
    return new Param(name, sqlType, value);
  }

  private static final String RESULT = "rs";

  private final JdbcTemplate jdbc;

  public Procedures(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  public void execute(String procedure, Param... params) {
    call(procedure, params).execute(values(params));
  }

  public <T> List<T> query(String procedure, RowMapper<T> mapper, Param... params) {
    Map<String, Object> out = call(procedure, params).returningResultSet(RESULT, mapper).execute(values(params));
    @SuppressWarnings("unchecked")
    List<T> rows = (List<T>) out.get(RESULT);
    return rows == null ? List.of() : rows;
  }

  public <T> Optional<T> queryOne(String procedure, RowMapper<T> mapper, Param... params) {
    List<T> rows = query(procedure, mapper, params);
    return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
  }

  private SimpleJdbcCall call(String procedure, Param... params) {
    SqlParameter[] declared = new SqlParameter[params.length];
    for (int i = 0; i < params.length; i++) {
      declared[i] = new SqlParameter(params[i].name(), params[i].sqlType());
    }
    return new SimpleJdbcCall(jdbc)
        .withSchemaName("dbo")
        .withProcedureName(procedure)
        .withoutProcedureColumnMetaDataAccess()
        .declareParameters(declared);
  }

  private static MapSqlParameterSource values(Param... params) {
    MapSqlParameterSource source = new MapSqlParameterSource();
    for (Param param : params) {
      source.addValue(param.name(), param.value());
    }
    return source;
  }
}
