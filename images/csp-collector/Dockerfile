# CSP collector: stdlib-only Go service that ingests CSP violation reports
# and ships normalized JSON records to VictoriaLogs. No third-party Go
# modules (go.mod has zero requires), so the build stage needs no network
# access beyond the base image.
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# Static binary: the runtime image has no libc to link against.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/csp-collector .

# Distroless static nonroot: no shell, no package manager, fixed UID/GID
# 65532. Only the binary is copied.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/csp-collector /csp-collector

EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/csp-collector"]

LABEL org.opencontainers.image.title="csp-collector" \
      org.opencontainers.image.description="CSP violation report collector shipping normalized records to VictoriaLogs" \
      org.opencontainers.image.source="https://github.com/jhart99/home-ops" \
      org.opencontainers.image.licenses="MIT"
