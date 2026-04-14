package com.lab3.dbsecurity.dto;

public class GradeDto {
  private String masv;
  private String mahp;
  private String tenhp;
  private String diemthiEncrypted;

  public String getMasv() {
    return masv;
  }

  public String getMahp() {
    return mahp;
  }

  public String getTenhp() {
    return tenhp;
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

  public void setTenhp(String tenhp) {
    this.tenhp = tenhp;
  }

  public void setDiemthiEncrypted(String diemthiEncrypted) {
    this.diemthiEncrypted = diemthiEncrypted;
  }
}
