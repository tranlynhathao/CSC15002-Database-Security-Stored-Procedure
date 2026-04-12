package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class EmployeeCreateRequest {
  @NotBlank(message = "Employee ID is required.")
  @Size(max = 20, message = "Employee ID must be at most 20 characters.")
  @Pattern(
      regexp = "^[A-Za-z0-9_-]+$",
      message = "Employee ID may contain only letters, numbers, hyphens, and underscores.")
  private String manv;

  @NotBlank(message = "Full name is required.")
  @Size(max = 100, message = "Full name must be at most 100 characters.")
  private String hoten;

  @NotBlank(message = "Email is required.")
  @Email(message = "Email format is invalid.")
  @Size(max = 100, message = "Email must be at most 100 characters.")
  private String email;

  @NotBlank(message = "Encrypted salary is required.")
  private String luongEncrypted;

  @NotBlank(message = "Username is required.")
  @Size(max = 100, message = "Username must be at most 100 characters.")
  @Pattern(regexp = "^\\S*$", message = "Username must not contain spaces.")
  private String tendn;

  @NotBlank(message = "Client-side password hash is required.")
  @Pattern(
      regexp = "^[A-Fa-f0-9]{40}$",
      message = "Password hash must be a 40-character SHA1 hex string.")
  private String mkHash;

  @NotBlank(message = "Public key is required.")
  @Size(max = 500, message = "Public key must be at most 500 characters.")
  private String pub;

  public String getManv() {
    return manv;
  }

  public String getHoten() {
    return hoten;
  }

  public String getEmail() {
    return email;
  }

  public String getLuongEncrypted() {
    return luongEncrypted;
  }

  public String getTendn() {
    return tendn;
  }

  public String getMkHash() {
    return mkHash;
  }

  public String getPub() {
    return pub;
  }

  public void setManv(String manv) {
    this.manv = manv;
  }

  public void setHoten(String hoten) {
    this.hoten = hoten;
  }

  public void setEmail(String email) {
    this.email = email;
  }

  public void setLuongEncrypted(String luongEncrypted) {
    this.luongEncrypted = luongEncrypted;
  }

  public void setTendn(String tendn) {
    this.tendn = tendn;
  }

  public void setMkHash(String mkHash) {
    this.mkHash = mkHash;
  }

  public void setPub(String pub) {
    this.pub = pub;
  }
}
