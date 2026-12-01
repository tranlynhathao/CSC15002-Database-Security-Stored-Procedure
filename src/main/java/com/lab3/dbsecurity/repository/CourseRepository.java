package com.lab3.dbsecurity.repository;

import com.lab3.dbsecurity.db.Procedures;
import com.lab3.dbsecurity.dto.CourseDto;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class CourseRepository {

  private final Procedures procedures;

  public CourseRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public List<CourseDto> findAll() {
    return procedures.query(
        "USP_COURSE_LIST",
        (rs, i) -> {
          CourseDto dto = new CourseDto();
          dto.setMahp(rs.getString("MAHP"));
          dto.setTenhp(rs.getString("TENHP"));
          dto.setSotc(rs.getInt("SOTC"));
          return dto;
        });
  }
}
