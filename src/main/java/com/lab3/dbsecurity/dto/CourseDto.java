package com.lab3.dbsecurity.dto;

public class CourseDto {
  private String mahp;
  private String tenhp;
  private Integer sotc;

  public String getMahp() {
    return mahp;
  }

  public String getTenhp() {
    return tenhp;
  }

  public Integer getSotc() {
    return sotc;
  }

  public void setMahp(String mahp) {
    this.mahp = mahp;
  }

  public void setTenhp(String tenhp) {
    this.tenhp = tenhp;
  }

  public void setSotc(Integer sotc) {
    this.sotc = sotc;
  }
}
