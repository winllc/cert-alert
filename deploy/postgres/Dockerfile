# The PostgreSQL image cert-alert ships and tests against, pinned by digest: the one the
# release bundle saves for customers (scripts/release-bundle.sh), the Helm chart's embedded
# database and pre-upgrade backup (deploy/helm/cert-alert/values.yaml), the source tree's
# docker-compose.yml and CI's PostgreSQL test suite. Nothing builds this file: it is here so
# Dependabot's docker ecosystem keeps the pin current, and so there is one place that names
# the image. CI's "One PostgreSQL image" step fails when any of those others disagree with it,
# and the image job scans it.
FROM docker.io/library/postgres:19.0-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8
