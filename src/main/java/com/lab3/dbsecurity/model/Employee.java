package com.lab3.dbsecurity.model;

import java.io.Serializable;
import java.math.BigDecimal;

public class Employee implements Serializable {

  private String manv;
  private String hoten;
  private String email;
  private BigDecimal luong;
  private String tendn;
  private String pubkey;

  public Employee() {}

  public Employee(
      String manv, String hoten, String email, BigDecimal luong, String tendn, String pubkey) {
    this.manv = manv;
    this.hoten = hoten;
    this.email = email;
    this.luong = luong;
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

  public BigDecimal getLuong() {
    return luong;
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

  public void setLuong(BigDecimal luong) {
    this.luong = luong;
  }

  public void setTendn(String tendn) {
    this.tendn = tendn;
  }

  public void setPubkey(String pubkey) {
    this.pubkey = pubkey;
  }
}
