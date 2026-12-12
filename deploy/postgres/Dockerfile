# The PostgreSQL image cert-alert ships and tests against, pinned by digest: the one the
# release bundle saves for customers (scripts/release-bundle.sh), the Helm chart's embedded
# database and pre-upgrade backup (deploy/helm/cert-alert/values.yaml), the source tree's
# docker-compose.yml and CI's PostgreSQL test suite. Nothing builds this file: it is here so
# Dependabot's docker ecosystem keeps the pin current, and so there is one place that names
# the image. CI's "One PostgreSQL image" step fails when any of those others disagree with it,
# and the image job scans it.
FROM docker.io/library/postgres:17.12-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67
