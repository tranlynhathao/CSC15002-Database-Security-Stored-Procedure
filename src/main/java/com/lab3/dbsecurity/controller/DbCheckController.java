package com.lab3.dbsecurity.controller;

import com.lab3.dbsecurity.model.ApiResponse;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DbCheckController {

  @Autowired private DataSource dataSource;

  @GetMapping("/api/db-check")
  public ApiResponse<Map<String, Object>> check() {
    // Connect without requiring a specific database so we can diagnose
    JdbcTemplate jdbc = new JdbcTemplate(dataSource);

    Map<String, Object> info = new LinkedHashMap<>();
    info.put("currentDb", jdbc.queryForObject("SELECT DB_NAME()", String.class));
    info.put("loginName", jdbc.queryForObject("SELECT SYSTEM_USER", String.class));

    List<String> databases = jdbc.queryForList(
        "SELECT name FROM sys.databases WHERE HAS_DBACCESS(name) = 1 ORDER BY name",
        String.class);
    info.put("accessibleDatabases", databases);

    return ApiResponse.success(info, "Connected to SQL Server successfully.");
  }
}
