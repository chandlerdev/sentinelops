# Build: docker build -t sentinelops/recon-runner:latest -f recon-runner/Dockerfile .
# The Playwright base image already has Chromium + its OS dependencies preinstalled, matching the
# "playwright install chromium" step so no further download happens inside the sandboxed container.
FROM mcr.microsoft.com/playwright/java:v1.48.0-jammy

WORKDIR /app
COPY target/recon-runner.jar /app/recon-runner.jar

ENTRYPOINT ["java", "-jar", "/app/recon-runner.jar"]
