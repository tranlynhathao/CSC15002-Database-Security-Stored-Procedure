package com.lab3.dbsecurity.it;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import jakarta.servlet.http.Cookie;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.sql.Connection;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
abstract class AbstractSqlServerIT {

  static final SqlServerEnvironment ENV = SqlServerEnvironment.get();
  static final JsonMapper JSON = JsonMapper.builder().build();
  static final String ADMIN_USER = "it-admin";
  private static final AtomicInteger SEQUENCE = new AtomicInteger();

  @Autowired MockMvc mvc;

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("spring.datasource.url", ENV::jdbcUrl);
    registry.add("spring.datasource.username", () -> "dbsec_app");
    registry.add("spring.datasource.password", () -> ENV.appPassword);
    registry.add("DB_TRUSTSTORE_PASSWORD", () -> SqlServerEnvironment.TRUSTSTORE_PASSWORD);
    registry.add("app.integrity.active-kid", () -> "it-2026a");
    registry.add("app.integrity.keys-dir", ENV.keysDir::toString);
    registry.add("app.integrity.checkpoint-file", ENV.checkpointFile::toString);
    registry.add("app.bootstrap.admin.manv", () -> "ADM01");
    registry.add("app.bootstrap.admin.username", () -> ADMIN_USER);
    registry.add("app.bootstrap.admin.password-file", ENV.adminPasswordFile::toString);
  }

  /** A unique suffix so tests sharing one database never collide. */
  static String unique(String prefix) {
    return prefix + (System.nanoTime() % 100_000) + SEQUENCE.incrementAndGet();
  }

  /** Behaves like a browser: cookie jar, real CSRF token from the XSRF-TOKEN cookie, session rotation. */
  final class Client {
    private MockHttpSession session = new MockHttpSession();
    private String xsrf;
    private final String address;

    Client() {
      this("10.20." + (SEQUENCE.incrementAndGet() % 250) + "." + (1 + SEQUENCE.get() % 250));
    }

    Client(String address) {
      this.address = address;
    }

    Response call(HttpMethod method, String url, Object body) throws Exception {
      if (xsrf == null) {
        absorb(mvc.perform(request(HttpMethod.GET, "/login.html").session(session).with(r -> { r.setRemoteAddr(address); return r; })).andReturn());
      }
      MockHttpServletRequestBuilder builder =
          request(method, url).session(session).with(r -> { r.setRemoteAddr(address); return r; }).accept(MediaType.APPLICATION_JSON);
      if (xsrf != null) {
        builder.cookie(new Cookie("XSRF-TOKEN", xsrf)).header("X-XSRF-TOKEN", xsrf);
      }
      if (body != null) {
        builder.contentType(MediaType.APPLICATION_JSON).content(body instanceof String s ? s : JSON.writeValueAsString(body));
      }
      MvcResult result = mvc.perform(builder).andReturn();
      absorb(result);
      return new Response(result.getResponse());
    }

    Response get(String url) throws Exception {
      return call(HttpMethod.GET, url, null);
    }

    Response post(String url, Object body) throws Exception {
      return call(HttpMethod.POST, url, body);
    }

    Response put(String url, Object body) throws Exception {
      return call(HttpMethod.PUT, url, body);
    }

    String sessionId() {
      return session.getId();
    }

    MockHttpSession session() {
      return session;
    }

    private void absorb(MvcResult result) {
      if (result.getRequest().getSession(false) instanceof MockHttpSession current) {
        session = current;
      }
      for (Cookie cookie : result.getResponse().getCookies()) {
        if ("XSRF-TOKEN".equals(cookie.getName())) {
          xsrf = cookie.getMaxAge() == 0 ? null : cookie.getValue();
        }
      }
    }
  }

  record Response(MockHttpServletResponse raw) {
    int status() {
      return raw.getStatus();
    }

    String body() throws Exception {
      return raw.getContentAsString();
    }

    JsonNode json() throws Exception {
      return JSON.readTree(body());
    }

    JsonNode data() throws Exception {
      return json().get("data");
    }

    String message() throws Exception {
      return json().path("message").asString();
    }
  }

  // ---------- scenario helpers ----------

  Client login(String username, String password) throws Exception {
    Client client = new Client();
    Response r = client.post("/api/auth/login", new Login(username, password));
    if (r.status() != 200) {
      throw new AssertionError("login failed for " + username + ": " + r.status() + " " + r.body());
    }
    return client;
  }

  record Login(String tendn, String password) {}

  record Staff(String manv, String username, String password, KeyPair encryptionKey) {}

  Staff createStaff(Client admin) throws Exception {
    String manv = unique("NV");
    String username = unique("staff");
    String password = "staff password " + manv;
    Response created =
        admin.post(
            "/api/employees",
            new java.util.LinkedHashMap<>(
                java.util.Map.of(
                    "manv", manv, "hoten", "Synthetic " + manv, "email", manv.toLowerCase() + "@example.test",
                    "tendn", username, "role", "STAFF", "initialPassword", password)));
    if (created.status() != 200) {
      throw new AssertionError("create staff: " + created.body());
    }
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    return new Staff(manv, username, password, generator.generateKeyPair());
  }

  static String spkiPem(PublicKey key) {
    return "-----BEGIN PUBLIC KEY-----" + Base64.getEncoder().encodeToString(key.getEncoded()) + "-----END PUBLIC KEY-----";
  }

  /** Same parameters as the browser: RSA-OAEP with SHA-256 for both the hash and MGF1. */
  static String encrypt(PublicKey key, String plaintext) throws Exception {
    Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key, new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
    return Base64.getEncoder().encodeToString(cipher.doFinal(plaintext.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
  }

  /** A signed-in staff member who has registered a key, owns a class and has one student. */
  record Lecturer(Staff staff, Client client, String malop, String masv) {}

  Lecturer lecturerWithStudent() throws Exception {
    Client admin = login(ADMIN_USER, ENV.adminPassword);
    Staff staff = createStaff(admin);
    Client client = login(staff.username(), staff.password());
    Response key = client.put("/api/employees/me/public-key", java.util.Map.of("publicKeyPem", spkiPem(staff.encryptionKey().getPublic())));
    if (key.status() != 200) {
      throw new AssertionError("register key: " + key.body());
    }
    String malop = unique("L");
    String masv = unique("SV");
    client.post("/api/classes", java.util.Map.of("malop", malop, "tenlop", "Class " + malop));
    Response student =
        client.post(
            "/api/classes/" + malop + "/students",
            java.util.Map.of("masv", masv, "hoten", "Student " + masv, "malop", malop, "tendn", masv.toLowerCase(), "password", "student passphrase 2026"));
    if (student.status() != 200) {
      throw new AssertionError("create student: " + student.body());
    }
    return new Lecturer(staff, client, malop, masv);
  }

  Response saveGrade(Lecturer lecturer, String mahp, String score) throws Exception {
    String payload = "{\"masv\":\"" + lecturer.masv() + "\",\"mahp\":\"" + mahp + "\",\"manv\":\"" + lecturer.staff().manv() + "\",\"diemthi\":\"" + score + "\"}";
    return lecturer.client().put(
        "/api/grades",
        java.util.Map.of("masv", lecturer.masv(), "mahp", mahp, "diemthiEncrypted", encrypt(lecturer.staff().encryptionKey().getPublic(), payload)));
  }

  JsonNode grade(Lecturer lecturer, String mahp) throws Exception {
    for (JsonNode g : lecturer.client().get("/api/grades?masv=" + lecturer.masv()).data()) {
      if (mahp.equals(g.get("mahp").asString())) {
        return g;
      }
    }
    return null;
  }

  // ---------- direct database access (to act as a DBA or as the runtime principal) ----------

  static List<List<Object>> query(String user, String sql, Object... args) throws Exception {
    try (Connection c = ENV.connect(user); var st = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        st.setObject(i + 1, args[i]);
      }
      List<List<Object>> rows = new ArrayList<>();
      if (st.execute()) {
        try (ResultSet rs = st.getResultSet()) {
          int columns = rs.getMetaData().getColumnCount();
          while (rs.next()) {
            List<Object> row = new ArrayList<>();
            for (int i = 1; i <= columns; i++) {
              row.add(rs.getObject(i));
            }
            rows.add(row);
          }
        }
      }
      return rows;
    }
  }

  static int update(String user, String sql, Object... args) throws Exception {
    try (Connection c = ENV.connect(user); var st = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        st.setObject(i + 1, args[i]);
      }
      return st.executeUpdate();
    }
  }
}
