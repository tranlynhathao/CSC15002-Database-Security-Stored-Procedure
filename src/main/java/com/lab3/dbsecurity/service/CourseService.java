package com.lab3.dbsecurity.service;

import com.lab3.dbsecurity.dto.CourseDto;
import com.lab3.dbsecurity.repository.CourseRepository;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class CourseService {

  @Autowired private CourseRepository courseRepository;

  public List<CourseDto> getAllCourses() {
    return courseRepository.findAll();
  }
}
