package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class LoginRequest {
  @NotBlank(message = "Username is required.")
  @Size(max = 100, message = "Username must be at most 100 characters.")
  private String tendn;

  @NotBlank(message = "Password is required.")
  @Size(max = 100, message = "Password must be at most 100 characters.")
  private String matkhau;

  public String getTendn() {
    return tendn;
  }

  public String getMatkhau() {
    return matkhau;
  }

  public void setTendn(String tendn) {
    this.tendn = tendn;
  }

  public void setMatkhau(String matkhau) {
    this.matkhau = matkhau;
  }
}
