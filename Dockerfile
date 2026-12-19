# Build
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q -DskipTests package

# Run
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 patchwarden
COPY --from=build /src/target/patchwarden.jar /app/patchwarden.jar
USER patchwarden
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/patchwarden.jar"]
