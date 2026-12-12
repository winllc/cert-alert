# The PostgreSQL image cert-alert ships and tests against, pinned by digest: the one the
# release bundle saves for customers (scripts/release-bundle.sh), the Helm chart's embedded
# database and pre-upgrade backup (deploy/helm/cert-alert/values.yaml), the source tree's
# docker-compose.yml and CI's PostgreSQL test suite. Nothing builds this file: it is here so
# Dependabot's docker ecosystem keeps the pin current, and so there is one place that names
# the image. CI's "One PostgreSQL image" step fails when any of those others disagree with it,
# and the image job scans it.
FROM docker.io/library/postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b
