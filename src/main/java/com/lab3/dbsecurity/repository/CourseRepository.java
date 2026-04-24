package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.dto.CourseDto;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.SimpleJdbcCall;
import org.springframework.stereotype.Repository;

@Repository
public class CourseRepository {

  @Autowired private JdbcTemplate jdbc;

  public List<CourseDto> findAll() {
    SimpleJdbcCall call =
        new SimpleJdbcCall(jdbc)
            .withProcedureName("SP_GET_ALL_COURSES")
            .withoutProcedureColumnMetaDataAccess()
            .returningResultSet(
                "courses",
                (rs, rowNum) -> {
                  CourseDto dto = new CourseDto();
                  dto.setMahp(rs.getString("MAHP"));
                  dto.setTenhp(rs.getString("TENHP"));
                  dto.setSotc(rs.getInt("SOTC"));
                  return dto;
                });

    Map<String, Object> result = call.execute(new HashMap<>());

    @SuppressWarnings("unchecked")
    List<CourseDto> list = (List<CourseDto>) result.get("courses");
    return list != null ? list : List.of();
  }
}
