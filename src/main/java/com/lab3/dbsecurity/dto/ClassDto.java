package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class ClassDto {
  @NotBlank(message = "Class ID is required.")
  @Size(max = 20, message = "Class ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Class ID may contain only letters, numbers, hyphens, and underscores.")
  private String malop;

  @NotBlank(message = "Class name is required.")
  @Size(max = 100, message = "Class name must be at most 100 characters.")
  private String tenlop;

  private String manv;
  private Integer soSinhVien;

  public String getMalop() {
    return malop;
  }

  public String getTenlop() {
    return tenlop;
  }

  public Integer getSoSinhVien() {
    return soSinhVien;
  }

  public String getManv() {
    return manv;
  }

  public void setMalop(String malop) {
    this.malop = malop;
  }

  public void setTenlop(String tenlop) {
    this.tenlop = tenlop;
  }

  public void setManv(String manv) {
    this.manv = manv;
  }

  public void setSoSinhVien(Integer soSinhVien) {
    this.soSinhVien = soSinhVien;
  }
}
