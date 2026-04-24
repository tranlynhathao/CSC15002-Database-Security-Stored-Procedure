package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class EncryptedGradeRequest {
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

  @NotBlank(message = "Encrypted exam score is required.")
  private String diemthiEncrypted;

  public String getMasv() {
    return masv;
  }

  public String getMahp() {
    return mahp;
  }

  public String getDiemthiEncrypted() {
    return diemthiEncrypted;
  }

  public void setMasv(String masv) {
    this.masv = masv;
  }

  public void setMahp(String mahp) {
    this.mahp = mahp;
  }

  public void setDiemthiEncrypted(String diemthiEncrypted) {
    this.diemthiEncrypted = diemthiEncrypted;
  }
}
