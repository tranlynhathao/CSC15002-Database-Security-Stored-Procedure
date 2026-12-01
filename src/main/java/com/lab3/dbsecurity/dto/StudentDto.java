package com.lab3.dbsecurity.dto;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.PastOrPresent;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.LocalDate;

public class StudentDto {
  @NotBlank(message = "Student ID is required.")
  @Size(max = 20, message = "Student ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Student ID may contain only letters, numbers, hyphens, and underscores.")
  private String masv;

  @NotBlank(message = "Full name is required.")
  @Size(max = 100, message = "Full name must be at most 100 characters.")
  private String hoten;

  @JsonFormat(pattern = "yyyy-MM-dd")
  @PastOrPresent(message = "Date of birth must not be in the future.")
  private LocalDate ngaysinh;

  @Size(max = 200, message = "Address must be at most 200 characters.")
  private String diachi;

  @NotBlank(message = "Class ID is required.")
  @Size(max = 20, message = "Class ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Class ID may contain only letters, numbers, hyphens, and underscores.")
  private String malop;

  @NotBlank(message = "Username is required.")
  @Size(max = 50, message = "Username must be at most 50 characters.")
  @Pattern(regexp = "^\\S+$", message = "Username must not contain spaces.")
  private String tendn;

  /**
   * Plaintext password for the student account, sent over TLS and hashed with Argon2id on the
   * server. Optional on update (blank keeps the current password). Never serialized in responses.
   */
  @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
  @Size(max = 128, message = "Password must be at most 128 characters.")
  private String password;

  public String getMasv() {
    return masv;
  }

  public String getHoten() {
    return hoten;
  }

  public LocalDate getNgaysinh() {
    return ngaysinh;
  }

  public String getDiachi() {
    return diachi;
  }

  public String getMalop() {
    return malop;
  }

  public String getTendn() {
    return tendn;
  }

  public String getPassword() {
    return password;
  }

  public void setMasv(String masv) {
    this.masv = masv;
  }

  public void setHoten(String hoten) {
    this.hoten = hoten;
  }

  public void setNgaysinh(LocalDate ngaysinh) {
    this.ngaysinh = ngaysinh;
  }

  public void setDiachi(String diachi) {
    this.diachi = diachi;
  }

  public void setMalop(String malop) {
    this.malop = malop;
  }

  public void setTendn(String tendn) {
    this.tendn = tendn;
  }

  public void setPassword(String password) {
    this.password = password;
  }
}
