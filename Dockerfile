# syntax=docker/dockerfile:1
# Build stage: JDK and Maven exist only here.
FROM eclipse-temurin:25-jdk-jammy@sha256:43d6f1775a0660b561c1c42edfdf8538a89672a040961acb3730c3ccc53c53de AS build
WORKDIR /src
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN ./mvnw -B -q dependency:go-offline
COPY src src
RUN ./mvnw -B -q -DskipTests package && cp target/dbsecurity-*.jar /app.jar && mkdir -p /state/var/lib/dbsec

# Runtime stage: distroless Java 21 (Debian 13), no shell or package manager, runs as the non-root user 65532.
FROM gcr.io/distroless/java21-debian13:nonroot@sha256:128bd878463537eef7771b50fecf68faace9089f654a2d233f1c4f344e6817d9
COPY --from=build --chown=65532:65532 /app.jar /app/app.jar
# Integrity checkpoint journal directory; an empty named volume inherits this ownership.
COPY --from=build --chown=65532:65532 /state/var/lib/dbsec /var/lib/dbsec
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
