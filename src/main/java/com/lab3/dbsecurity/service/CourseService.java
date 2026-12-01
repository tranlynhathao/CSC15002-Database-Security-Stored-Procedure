package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.CourseDto;
import com.lab3.dbsecurity.repository.CourseRepository;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class CourseService {

  private final CourseRepository courses;

  public CourseService(CourseRepository courses) {
    this.courses = courses;
  }

  public List<CourseDto> list() {
    return courses.findAll();
  }
}
