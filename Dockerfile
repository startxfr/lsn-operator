# Build the manager binary
FROM docker.io/library/golang:1.26.12@sha256:805f66418d40714e1e2d270cf9f67d6e5e058bb059f0a39d3e51e924b27e33a8 AS builder
ARG TARGETOS
ARG TARGETARCH
# The version of the release, such as 0.10.0 or 0.10.0-rc.1: the operator compares it with the
# minOperatorVersion of a suite release. A build without it is "dev" and enforces nothing.
ARG VERSION=dev

WORKDIR /workspace
# Copy the Go Modules manifests and cache the dependencies before the sources
COPY go.mod go.mod
COPY go.sum go.sum
RUN go mod download

# Copy the go source
COPY cmd/main.go cmd/main.go
COPY api/ api/
COPY internal/ internal/

# GOARCH has no default, so the binary matches the platform of the build (buildx sets it).
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -a -ldflags "-X github.com/startxfr/lsn-operator/internal/version.Version=${VERSION}" -o manager cmd/main.go

# UBI 9 micro keeps a later Red Hat certification of the operator image open (ADR-0003).
FROM registry.access.redhat.com/ubi9/ubi-micro:9.6

LABEL name="lsn-operator" \
      vendor="STARTX" \
      summary="Kubernetes operator for La Suite numérique" \
      description="STARTX project built on La Suite numérique. Not an official DINUM or ANCT project." \
      license="MIT" \
      org.opencontainers.image.source="https://github.com/startxfr/lsn-operator"

WORKDIR /
COPY --from=builder /workspace/manager .
# ubi-micro has no CA bundle, and the operator pulls suite releases and charts over HTTPS.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE /licenses/LICENSE
USER 65532:65532

ENTRYPOINT ["/manager"]
