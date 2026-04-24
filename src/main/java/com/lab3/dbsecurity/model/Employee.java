package com.lab3.dbsecurity.model;

import java.io.Serializable;

public class Employee implements Serializable {

  private String manv;
  private String hoten;
  private String email;
  private String luongEncrypted;
  private String tendn;
  private String pubkey;

  public Employee() {}

  public Employee(
      String manv,
      String hoten,
      String email,
      String luongEncrypted,
      String tendn,
      String pubkey) {
    this.manv = manv;
    this.hoten = hoten;
    this.email = email;
    this.luongEncrypted = luongEncrypted;
    this.tendn = tendn;
    this.pubkey = pubkey;
  }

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

  public String getPubkey() {
    return pubkey;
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

  public void setPubkey(String pubkey) {
    this.pubkey = pubkey;
  }
}
