# syntax=docker/dockerfile:1
FROM postgres:18-alpine
# The base image lags behind Alpine security fixes, and gosu (a Go binary, used
# only to step down from root) carries the CVEs of the Go release it was built
# with. The lab starts the server as postgres, so gosu is never called
# (docs/SECURITY_ASSESSMENT.md, F-15).
RUN apk upgrade --no-cache && rm /usr/local/bin/gosu
USER postgres
