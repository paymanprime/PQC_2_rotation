FROM maven:3-eclipse-temurin-21 AS build
COPY . /src
RUN mvn -f /src package
FROM eclipse-temurin:21-jre
COPY certs/corp-root.crt /usr/local/share/ca-certificates/corp-root.crt
RUN update-ca-certificates
