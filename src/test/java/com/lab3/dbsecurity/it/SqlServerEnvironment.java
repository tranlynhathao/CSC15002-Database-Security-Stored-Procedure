package com.lab3.dbsecurity.it;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.mssqlserver.MSSQLServerContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * One SQL Server 2022 container for all integration tests, configured like the deployment:
 *
 * <ul>
 *   <li>TLS forced (forceencryption = 1, TLS 1.2 only) with a server certificate issued by a CA
 *       generated for this run; clients validate it (trustServerCertificate=false).
 *   <li>Schema applied by database/hardened/apply.sh with three identities: sa (bootstrap and
 *       SQL Server Audit), dbsec_migrator (schema), dbsec_app (runtime, EXECUTE only).
 *   <li>Random passwords and an Ed25519 record-signing key generated per run.
 * </ul>
 *
 * Microsoft publishes SQL Server Linux images for x86-64 only. On an arm64 workstation the image
 * runs under emulation, which Microsoft does not support; the supported run is the x86-64 CI job.
 */
public final class SqlServerEnvironment {

  static final String IMAGE = "mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04";
  static final String TRUSTSTORE_PASSWORD = "it-truststore";

  private static SqlServerEnvironment instance;

  final Path work;
  final MSSQLServerContainer container;
  final String saPassword;
  final String migratorPassword;
  final String appPassword;
  final Path truststore;
  final Path foreignTruststore;
  final Path keysDir;
  final Path checkpointFile;
  final Path adminPasswordFile;
  final String adminPassword;
  final KeyPair signingKey;

  public static synchronized SqlServerEnvironment get() {
    if (instance == null) {
      try {
        instance = new SqlServerEnvironment();
      } catch (Exception e) {
        throw new IllegalStateException("SQL Server integration environment failed to start", e);
      }
    }
    return instance;
  }

  private SqlServerEnvironment() throws Exception {
    work = Files.createTempDirectory("dbsec-it");
    saPassword = password();
    migratorPassword = password();
    appPassword = password();
    adminPassword = "it admin " + password();

    // ----- TLS material: a CA for this run, a server certificate for localhost, and an unrelated CA -----
    Path tls = Files.createDirectories(work.resolve("tls"));
    run(tls, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=dbsec-it-ca",
        "-keyout", "ca.key", "-out", "ca.crt");
    run(tls, "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr");
    Files.writeString(tls.resolve("san.ext"), "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
    run(tls, "openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "2", "-extfile", "san.ext", "-out", "server.crt");
    run(tls, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=unrelated-ca",
        "-keyout", "other.key", "-out", "other.crt");
    String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
    truststore = tls.resolve("truststore.p12");
    foreignTruststore = tls.resolve("foreign.p12");
    run(tls, keytool, "-importcert", "-noprompt", "-alias", "ca", "-file", "ca.crt", "-keystore", truststore.toString(),
        "-storetype", "PKCS12", "-storepass", TRUSTSTORE_PASSWORD);
    run(tls, keytool, "-importcert", "-noprompt", "-alias", "ca", "-file", "other.crt", "-keystore", foreignTruststore.toString(),
        "-storetype", "PKCS12", "-storepass", TRUSTSTORE_PASSWORD);
    Files.writeString(
        tls.resolve("mssql.conf"),
        "[network]\ntlscert = /var/opt/mssql/certs/server.crt\ntlskey = /var/opt/mssql/certs/server.key\n"
            + "tlsprotocols = 1.2\nforceencryption = 1\n");

    // ----- secrets for apply.sh -----
    Path secrets = Files.createDirectories(work.resolve("secrets"));
    Files.writeString(secrets.resolve("sa.pw"), saPassword);
    Files.writeString(secrets.resolve("migrator.pw"), migratorPassword);
    Files.writeString(secrets.resolve("app.pw"), appPassword);

    container =
        new MSSQLServerContainer(DockerImageName.parse(IMAGE))
            .acceptLicense()
            .withPassword(saPassword)
            .withCreateContainerCmdModifier(cmd -> cmd.withPlatform("linux/amd64"))
            // Testcontainers' readiness probe also validates the server certificate against this run's CA.
            .withUrlParam("trustStore", truststore.toString())
            .withUrlParam("trustStoreType", "PKCS12")
            .withUrlParam("trustStorePassword", TRUSTSTORE_PASSWORD)
            .withUrlParam("hostNameInCertificate", "localhost")
            .withCopyFileToContainer(MountableFile.forHostPath(tls.resolve("server.crt"), 0644), "/var/opt/mssql/certs/server.crt")
            .withCopyFileToContainer(MountableFile.forHostPath(tls.resolve("server.key"), 0644), "/var/opt/mssql/certs/server.key")
            .withCopyFileToContainer(MountableFile.forHostPath(tls.resolve("mssql.conf"), 0644), "/var/opt/mssql/mssql.conf")
            .withCopyFileToContainer(MountableFile.forHostPath(Path.of("database/hardened"), 0755), "/opt/dbsec/hardened")
            .withCopyFileToContainer(MountableFile.forHostPath(secrets, 0700), "/opt/dbsec/secrets")
            .withStartupTimeoutSeconds(600);
    container.start();

    exec("root", "mkdir -p /var/opt/mssql/audit && chown mssql /var/opt/mssql/audit");
    ExecResult applied =
        exec(
            "root",
            "SQLSERVER=localhost,1433 SA_PASSWORD_FILE=/opt/dbsec/secrets/sa.pw "
                + "MIGRATOR_PASSWORD_FILE=/opt/dbsec/secrets/migrator.pw APP_PASSWORD_FILE=/opt/dbsec/secrets/app.pw "
                + "bash /opt/dbsec/hardened/apply.sh");
    if (applied.getExitCode() != 0) {
      throw new IllegalStateException("apply.sh failed:\n" + applied.getStdout() + applied.getStderr());
    }

    // ----- record-signing key and checkpoint, outside the database -----
    keysDir = Files.createDirectories(work.resolve("integrity-keys"));
    signingKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    writePem(keysDir.resolve("it-2026a.pub.pem"), "PUBLIC KEY", signingKey.getPublic().getEncoded());
    writePem(keysDir.resolve("it-2026a.key.pem"), "PRIVATE KEY", signingKey.getPrivate().getEncoded());
    checkpointFile = work.resolve("checkpoints/checkpoints.log");
    adminPasswordFile = work.resolve("admin.pw");
    Files.writeString(adminPasswordFile, adminPassword);
  }

  int port() {
    return container.getMappedPort(1433);
  }

  String jdbcUrl(Path trust, String hostNameInCertificate) {
    return "jdbc:sqlserver://localhost:" + port() + ";databaseName=QLSVNhom;encrypt=true;trustServerCertificate=false"
        + ";hostNameInCertificate=" + hostNameInCertificate + ";trustStore=" + trust + ";trustStoreType=PKCS12"
        + ";trustStorePassword=" + TRUSTSTORE_PASSWORD + ";loginTimeout=30";
  }

  String jdbcUrl() {
    return jdbcUrl(truststore, "localhost");
  }

  Connection connect(String user) throws SQLException {
    String password =
        switch (user) {
          case "sa" -> saPassword;
          case "dbsec_migrator" -> migratorPassword;
          case "dbsec_app" -> appPassword;
          default -> throw new IllegalArgumentException(user);
        };
    return DriverManager.getConnection(jdbcUrl(), user, password);
  }

  ExecResult exec(String user, String shell) throws IOException, InterruptedException {
    return container.execInContainerWithUser(user, "bash", "-c", shell);
  }

  private static String password() {
    byte[] bytes = new byte[12];
    new SecureRandom().nextBytes(bytes);
    return "Aa1!" + HexFormat.of().formatHex(bytes);
  }

  private static void writePem(Path file, String label, byte[] der) throws IOException {
    String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
    Files.writeString(file, "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n");
  }

  private static void run(Path dir, String... command) throws IOException, InterruptedException {
    Process process = new ProcessBuilder(List.of(command)).directory(dir.toFile()).redirectErrorStream(true).start();
    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (!process.waitFor(60, TimeUnit.SECONDS) || process.exitValue() != 0) {
      throw new IllegalStateException(String.join(" ", command[0], command.length > 1 ? command[1] : "") + " failed:\n" + output);
    }
  }
}
