package com.lab3.dbsecurity.dto;

import jakarta.validation.constraints.NotBlank;

public class EmployeePublicKeyUpdateRequest {

  @NotBlank(message = "Public key is required.")
  private String pub;

  public String getPub() {
    return pub;
  }

  public void setPub(String pub) {
    this.pub = pub;
  }
}
