package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class LoginRequest {
  @NotBlank(message = "Employee ID is required.")
  @Size(max = 20, message = "Employee ID must be at most 20 characters.")
  private String manv;

  @NotBlank(message = "Password is required.")
  @Size(max = 100, message = "Password must be at most 100 characters.")
  private String matkhau;

  public String getManv() {
    return manv;
  }

  public String getMatkhau() {
    return matkhau;
  }

  public void setManv(String manv) {
    this.manv = manv;
  }

  public void setMatkhau(String matkhau) {
    this.matkhau = matkhau;
  }
}
