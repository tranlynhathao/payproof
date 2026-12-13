# syntax=docker/dockerfile:1
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -q -B dependency:go-offline
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -q -B -DskipTests package && cp target/payproof-*.jar /app.jar

FROM eclipse-temurin:21-jre-alpine
# the base image lags behind Alpine security fixes (docs/SECURITY_ASSESSMENT.md, F-01)
RUN apk upgrade --no-cache \
 && addgroup -S -g 10001 payproof && adduser -S -D -H -u 10001 -G payproof payproof
COPY --from=build /app.jar /opt/payproof/app.jar
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=30 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/actuator/health/readiness || exit 1
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-Djava.io.tmpdir=/tmp", "-jar", "/opt/payproof/app.jar"]
