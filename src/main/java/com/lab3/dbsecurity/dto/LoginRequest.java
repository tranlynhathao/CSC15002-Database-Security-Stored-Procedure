package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class LoginRequest {
  @NotBlank(message = "Username is required.")
  @Size(max = 100, message = "Username must be at most 100 characters.")
  private String tendn;

  @NotBlank(message = "Client-side password hash is required.")
  @Pattern(
      regexp = "^[A-Fa-f0-9]{40}$",
      message = "Password hash must be a 40-character SHA1 hex string.")
  private String matkhauHash;

  public String getTendn() {
    return tendn;
  }

  public String getMatkhauHash() {
    return matkhauHash;
  }

  public void setTendn(String tendn) {
    this.tendn = tendn;
  }

  public void setMatkhauHash(String matkhauHash) {
    this.matkhauHash = matkhauHash;
  }
}
