# Build: podman build -t <registry>/project-labeler:0.1.1 .
FROM registry.access.redhat.com/ubi9/go-toolset:1.27 AS build
WORKDIR /opt/app-root/src
COPY --chown=1001:0 go.mod go.sum ./
RUN go mod download
COPY --chown=1001:0 cmd/ cmd/
COPY --chown=1001:0 internal/ internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/project-labeler ./cmd

# ubi-minimal ships the system CA bundle, needed for TLS to Keycloak.
FROM registry.access.redhat.com/ubi9/ubi-minimal:latest
COPY --from=build /tmp/project-labeler /usr/local/bin/project-labeler
USER 65532
ENTRYPOINT ["/usr/local/bin/project-labeler"]
