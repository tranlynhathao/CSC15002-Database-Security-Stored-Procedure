package com.lab3.dbsecurity.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Source-level guards for properties that the strict CSP and the hardened data layer depend on.
 * These are regression checks on text, not behavioural tests; behaviour is covered by the web and
 * SQL Server integration tests.
 */
class StaticSourcePolicyTest {

  private static final Path STATIC = Path.of("src/main/resources/static");
  private static final Path SQL = Path.of("database/hardened");

  private static List<Path> files(Path root, String suffix) throws IOException {
    try (Stream<Path> s = Files.walk(root)) {
      return s.filter(p -> p.toString().endsWith(suffix)).toList();
    }
  }

  @Test
  void pagesHaveNoInlineScriptsHandlersOrStyles() throws IOException {
    Pattern inlineScript = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
    Pattern handler = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
    for (Path page : files(STATIC, ".html")) {
      String html = Files.readString(page);
      assertThat(inlineScript.matcher(html).find()).as("inline <script> in %s", page).isFalse();
      assertThat(handler.matcher(html).find()).as("inline event handler in %s", page).isFalse();
      assertThat(html).as("inline style in %s", page).doesNotContain("style=");
      assertThat(html).as("external origin in %s", page).doesNotContainPattern("(src|href)=\"https?://");
    }
  }

  @Test
  void scriptsDoNotGenerateInlineHandlersOrStorePrivateKeysAsText() throws IOException {
    for (Path script : files(STATIC, ".js")) {
      String js = Files.readString(script);
      assertThat(js).as("generated inline handler in %s", script).doesNotContainPattern("on(click|change|submit|input)=");
      assertThat(js).as("eval-like construct in %s", script).doesNotContainPattern("\\beval\\(|new Function\\(");
      assertThat(js).as("private key in web storage in %s", script).doesNotContainPattern("(sessionStorage|localStorage)\\.setItem\\([^)]*(PRIVATE|privatePem|key)");
    }
    String crypto = Files.readString(STATIC.resolve("assets/js/crypto.js"));
    assertThat(crypto).contains("importKey(\"pkcs8\", pkcs8, OAEP, false, [\"decrypt\"])");
  }

  @Test
  void clientNoLongerHashesPasswords() throws IOException {
    for (Path script : files(STATIC, ".js")) {
      assertThat(Files.readString(script)).as("client-side password hashing in %s", script).doesNotContainPattern("digest\\(\"SHA-1\"|sha1Hex|matkhauHash|mkHash");
    }
  }

  @Test
  void hardenedProceduresAvoidDynamicSqlAndTheSpPrefix() throws IOException {
    String procedures = Files.readString(SQL.resolve("20_procedures.sql"));
    assertThat(procedures).doesNotContainPattern("(?i)sp_executesql|EXEC\\s*\\(|EXECUTE\\s*\\(");
    assertThat(procedures).doesNotContainPattern("(?i)CREATE OR ALTER PROCEDURE dbo\\.SP_");
    assertThat(procedures).doesNotContainPattern("(?i)ENCRYPTBYASYMKEY|DECRYPTBYASYMKEY");
  }

  @Test
  void runtimeRoleIsGrantedProceduresIndividuallyAndNoBroadRoles() throws IOException {
    String grants = Files.readString(SQL.resolve("30_permissions.sql"));
    assertThat(grants).doesNotContainPattern("(?i)GRANT\\s+EXECUTE\\s+ON\\s+SCHEMA");
    assertThat(grants).doesNotContainPattern("(?i)ALTER ROLE (db_owner|db_datareader|db_datawriter|db_ddladmin) ADD MEMBER dbsec_app");
    assertThat(grants).doesNotContain("GRANT EXECUTE ON OBJECT::dbo.USP__AUDIT");
  }

  @Test
  void committedConfigurationContainsNoCredentialsOrDisabledCertificateValidation() throws IOException {
    String properties = Files.readString(Path.of("src/main/resources/application.properties"));
    assertThat(properties).doesNotContainPattern("(?i)trustServerCertificate=true");
    assertThat(properties).doesNotContainPattern("(?im)^spring\\.datasource\\.password=(?!\\$\\{)");
    assertThat(properties).doesNotContainPattern("\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b(?<!127\\.0\\.0\\.1)");
  }
}
