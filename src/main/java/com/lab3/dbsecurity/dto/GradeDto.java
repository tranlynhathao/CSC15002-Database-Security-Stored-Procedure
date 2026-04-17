package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;

public class GradeDto {
  @NotBlank(message = "Student ID is required.")
  @Size(max = 20, message = "Student ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Student ID may contain only letters, numbers, hyphens, and underscores.")
  private String masv;

  @NotBlank(message = "Course ID is required.")
  @Size(max = 20, message = "Course ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Course ID may contain only letters, numbers, hyphens, and underscores.")
  private String mahp;
  private String tenhp;

  @NotNull(message = "Exam score is required.")
  @DecimalMin(value = "0.0", message = "Exam score must be greater than or equal to 0.")
  @DecimalMax(value = "10.0", message = "Exam score must be less than or equal to 10.")
  @Digits(integer = 2, fraction = 2, message = "Exam score supports at most 2 decimal places.")
  private BigDecimal diemthi;
  private String diemthiDisplay;

  public String getMasv() {
    return masv;
  }

  public String getMahp() {
    return mahp;
  }

  public String getTenhp() {
    return tenhp;
  }

  public BigDecimal getDiemthi() {
    return diemthi;
  }

  public String getDiemthiDisplay() {
    if (diemthiDisplay != null && !diemthiDisplay.isBlank()) {
      return diemthiDisplay;
    }
    return diemthi != null ? diemthi.stripTrailingZeros().toPlainString() : null;
  }

  public void setMasv(String masv) {
    this.masv = masv;
  }

  public void setMahp(String mahp) {
    this.mahp = mahp;
  }

  public void setTenhp(String tenhp) {
    this.tenhp = tenhp;
  }

  public void setDiemthi(BigDecimal diemthi) {
    this.diemthi = diemthi;
  }

  public void setDiemthiDisplay(String display) {
    this.diemthiDisplay = display;
  }
}
