# syntax=docker/dockerfile:1

# cert-alert container image.
#
# Three stages: build the jar, split it into layers, assemble a runtime image from them.
# The split is what makes rebuilds cheap - the dependency layer is ~78MB and changes only
# when build.gradle.kts does, while the application layer is a couple of hundred kilobytes
# and changes on every commit. Keeping them in separate image layers means a code change
# pushes and pulls the small one.
#
# Built on Red Hat's Universal Base Image. UBI is freely redistributable and needs no
# subscription to pull or to run, and it is what a RHEL or OpenShift estate already has a
# patching story for - which for a deployment inside an accredited network is worth more
# than a smaller image.
#
# The base images are pinned by digest, with the tag kept to say which release it is: a
# build is reproducible, and what CI scanned is what ships. Dependabot keeps the digests
# current (.github/dependabot.yml), which is how patched bases arrive - as a reviewed pull
# request rather than silently. Written out on the FROM lines rather than as build
# arguments, because that is what Dependabot reads; moving to UBI 10, whose OpenJDK images
# are the same shape, is an edit of these three lines.

# ---------------------------------------------------------------------------------------
# 1. Build
# ---------------------------------------------------------------------------------------
FROM registry.access.redhat.com/ubi9/openjdk-21:1.24@sha256:bd995811a45eb587f97a105796f8f43df466a4269411a2a1642f0f9799f885db AS build

# These images run as uid 185 and their home is not writable for a Gradle build; nothing
# built here is shipped, so the build stage is root and the runtime stage is not.
USER root
WORKDIR /build

# The wrapper and build scripts first: these change far less often than the source, so the
# layer holding them - and the dependency resolution below - survives most rebuilds.
COPY gradlew gradlew.bat settings.gradle.kts build.gradle.kts gradle.properties ./
COPY gradle ./gradle
# .gitattributes keeps these LF, but a checkout made before it existed (or with
# core.autocrlf) hands over CRLF, and the kernel then looks for an interpreter "sh\r".
RUN sed -i 's/\r$//' gradlew && chmod +x gradlew

COPY src ./src

# A cache mount rather than the usual "resolve dependencies in an earlier layer" trick:
# the Gradle cache persists across builds without becoming an image layer, so nothing is
# re-downloaded and nothing is shipped. Needs BuildKit, the default in current Docker.
#
# Tests are CI's job, not the image build's: they need an in-memory LDAP server and a
# database, and repeating them here would slow every image build for no new signal.
# Build with --build-arg RUN_TESTS=true to run them anyway.
ARG RUN_TESTS=false
RUN --mount=type=cache,target=/root/.gradle,sharing=locked \
    if [ "$RUN_TESTS" = "true" ]; then \
        ./gradlew --no-daemon build; \
    else \
        ./gradlew --no-daemon bootJar -x test; \
    fi
# bootJar also leaves a *-plain.jar beside the real one, and taking the first jar in the
# directory would pick up whichever of the two the shell listed first. Written with a
# shell glob rather than find, because a minimal base is not obliged to carry findutils
# and a build that depends on it fails only once somebody changes the base image.
RUN set -eu; \
    jar=""; \
    for candidate in build/libs/*.jar; do \
        case "$candidate" in *-plain.jar) continue ;; esac; \
        jar="$candidate"; \
        break; \
    done; \
    test -n "$jar"; \
    cp "$jar" /build/application.jar

# ---------------------------------------------------------------------------------------
# 2. Split into layers
# ---------------------------------------------------------------------------------------
FROM registry.access.redhat.com/ubi9/openjdk-21:1.24@sha256:bd995811a45eb587f97a105796f8f43df466a4269411a2a1642f0f9799f885db AS extract

USER root
WORKDIR /extract
COPY --from=build /build/application.jar ./

# This Spring Boot version extracts to a plain jar plus a lib/ directory, with the jar's
# manifest Class-Path pointing at it - so the entrypoint is the jar itself, not a loader
# launcher. --application-filename keeps that name stable across version bumps.
RUN java -Djarmode=tools -jar application.jar extract \
        --layers --application-filename app.jar --destination extracted

# ---------------------------------------------------------------------------------------
# 3. Runtime
# ---------------------------------------------------------------------------------------
FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.24@sha256:856ee6542b8fdf09a065fd5439309fc3f3c821fb8efac48aa6191c93635dd907

USER root

ARG VERSION=0.0.1-SNAPSHOT
ARG REVISION=unknown
LABEL org.opencontainers.image.title="cert-alert" \
      org.opencontainers.image.description="Scrapes an LDAP directory for certificates and alerts before they expire" \
      org.opencontainers.image.source="https://github.com/winllc/cert-alert" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.vendor="ENS Solutions" \
      org.opencontainers.image.licenses="LicenseRef-ENS-Commercial" \
      com.enssolutions.license.terms="https://github.com/winllc/cert-alert/blob/main/LICENSE" \
      com.enssolutions.license.eula="https://github.com/winllc/cert-alert/blob/main/EULA" \
      org.opencontainers.image.base.name="registry.access.redhat.com/ubi9/openjdk-21-runtime" \
      com.enssolutions.license.path="/var/lib/ens/certalert/license.lic"

# Security updates Red Hat has published since the base image was built: the image scan
# fails the build on any HIGH or CRITICAL vulnerability with a fix, and the fix is usually
# here before a new base image is.
# PACKAGES_REFRESH changes on every CI build (the run id), so a cached layer never holds back an
# update: without it the build cache would keep whichever packages this step first saw.
ARG PACKAGES_REFRESH=
#
# Then curl, for the health check below. The minimal UBI these images are built on ships
# curl-minimal, which provides it - so this asks whether it is there rather than
# installing a second curl over the top of the one that is.
RUN microdnf update -y --nodocs \
 && if ! command -v curl >/dev/null 2>&1; then microdnf install -y --nodocs curl; fi \
 && microdnf clean all

# No user is created: the image already has one, uid 185, and it is the one Red Hat's
# tooling and its own documentation expect. Creating another would also mean installing
# shadow-utils, which the minimal base deliberately leaves out.
#
# Everything is owned by that uid and group 0, and given the group the same permissions as
# the owner. That is what makes the image work under OpenShift's default policy, which
# runs a container as an arbitrary uid that is always a member of group 0 - an image that
# only its own uid can write to starts and then cannot write anything.
WORKDIR /app

# Copied biggest-and-most-stable first, so a code change invalidates only the last layer.
COPY --from=extract --chown=185:0 /extract/extracted/dependencies/ ./
COPY --from=extract --chown=185:0 /extract/extracted/spring-boot-loader/ ./
COPY --from=extract --chown=185:0 /extract/extracted/snapshot-dependencies/ ./
COPY --from=extract --chown=185:0 /extract/extracted/application/ ./

# /app/data is only needed by the default H2 profile, which is for trying the thing out
# rather than for running it; a real deployment uses the postgres profile and writes nothing
# there. /var/lib/ens/certalert is the license's directory (see below): owned by uid 185 and
# group 0 with the group rwx, so it stays writable under OpenShift's arbitrary uid - the
# license screen writes the uploaded license there. /var/log/ens/certalert is where the audit
# trail's JSONL file goes when ENS_AUDIT_FILE points there; same ownership, same reason.
RUN mkdir -p /app/data \
    && chown -R 185:0 /app \
    && chmod -R g=u /app \
    && mkdir -p /var/lib/ens/certalert \
    && chown -R 185:0 /var/lib/ens \
    && chmod -R 0775 /var/lib/ens \
    && mkdir -p /var/log/ens/certalert \
    && chown -R 185:0 /var/log/ens \
    && chmod -R 0775 /var/log/ens

USER 185

# The ENS Solutions license, issued by the ENS licensing portal (ens-license/1) and checked
# offline against the ENS public key built into the jar. Never part of the image: the build
# context excludes *.lic. One persistent, WRITABLE directory holds everything licensing
# keeps - the license an administrator uploads on the license screen (Administration ->
# License), this installation's id that licenses are bound to, and the highest license
# revision seen - so it must survive upgrades: mount a named volume or a persistent volume
# claim there.
#
#   docker run -v ens-license:/var/lib/ens/certalert ...
#
# Without a license the application starts, but only sign-in and the license screen work.
# A license can also be put there before starting (docker compose cp, or a file copied
# into the volume); it is re-read whenever it changes, with no restart.
ENV ENS_LICENSE_STATE_DIR=/var/lib/ens/certalert \
    ENS_LICENSE_FILE=/var/lib/ens/certalert/license.lic
VOLUME /var/lib/ens

# The audit trail (ens-audit/1) goes to the database, and as raw JSON lines to stdout (on by
# default: ENS_AUDIT_STDOUT). Setting ENS_AUDIT_FILE=/var/log/ens/certalert/audit.jsonl
# also writes a rotated file here, for a forwarder to tail; mount a volume to keep it.
VOLUME /var/log/ens

# 8080 plain, 8443 when TLS is switched on for X.509 client certificates.
EXPOSE 8080 8443

# MaxRAMPercentage rather than a fixed -Xmx: the JVM reads the container's limit, so the
# heap follows whatever the orchestrator gives it. G1 named, because below about 1.8 GB the
# JVM picks SerialGC by itself, whose full collections stopped everything for up to 450 ms
# under load where G1's longest pause was 69 ms (OPS-3). 65% rather than 75%, because G1 and
# the rest of the process (metaspace, code, threads) took about 280 MB beyond a 1 GB heap.
# A heap dump in /tmp on running out, before the JVM exits for a restart.
ENV JAVA_OPTS="-XX:+UseG1GC -XX:MaxRAMPercentage=65.0 -XX:MaxMetaspaceSize=256m -XX:MaxDirectMemorySize=128m -XX:+ExitOnOutOfMemoryError -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/tmp" \
    SERVER_PORT=8080

# Docker and Compose honour this; Kubernetes ignores it and wants its own probes. Liveness
# (/livez) rather than the aggregate health, which turns DOWN when the directory is
# unreachable; and on the application's port even when MANAGEMENT_SERVER_PORT gives the
# actuator one of its own. Open, so it can be reached before anyone signs in. HTTPS when
# plain HTTP fails, since CERT_ALERT_TLS_ENABLED=true serves the same port over TLS (its
# certificate need not be trusted for this). Ten minutes to start, as the Helm chart allows:
# the first start's or an upgrade's migrations on a large database take a while.
HEALTHCHECK --interval=30s --timeout=5s --start-period=600s --retries=3 \
    CMD curl -fsS "http://localhost:${SERVER_PORT}/livez" \
        || curl -fsSk "https://localhost:${SERVER_PORT}/livez" || exit 1

# exec form, so the JVM is PID 1 and receives SIGTERM directly - which is what lets Spring
# shut down gracefully and the changelog connector stop mid-poll rather than being killed.
#
# These images set an ENTRYPOINT of their own for source-to-image builds; this replaces it,
# because what is being run here is a jar that was built somewhere else.
#
# "$@" and the trailing -- are what pass a container's arguments on to the application:
#
#   docker run cert-alert --spring.profiles.active=demo
#
# Without them `sh -c` takes those arguments as its own positional parameters and drops
# them, so every such argument was accepted in silence and did nothing. The -- becomes the
# shell's $0, leaving the real arguments as "$@".
#
# JAVA_OPTS is split at spaces into its flags, and nothing more: set -f stops the shell from
# expanding a * or ? in it into file names. It holds JVM flags only - no secret, since the
# command line is readable by anyone who can list the container's processes. The outbound
# trust store's password goes in CERT_ALERT_CA_TRUSTSTORE_PASSWORD, which the application
# reads itself.
ENTRYPOINT ["sh", "-c", "set -f; exec java $JAVA_OPTS -jar /app/app.jar \"$@\"", "--"]
