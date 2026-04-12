package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class LoginRequest {
  @NotBlank(message = "Employee ID is required.")
  @Size(max = 20, message = "Employee ID must be at most 20 characters.")
  private String manv;

  @NotBlank(message = "Client-side password hash is required.")
  @Pattern(
      regexp = "^[A-Fa-f0-9]{40}$",
      message = "Password hash must be a 40-character SHA1 hex string.")
  private String matkhauHash;

  public String getManv() {
    return manv;
  }

  public String getMatkhauHash() {
    return matkhauHash;
  }

  public void setManv(String manv) {
    this.manv = manv;
  }

  public void setMatkhauHash(String matkhauHash) {
    this.matkhauHash = matkhauHash;
  }
}
