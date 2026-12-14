# syntax=docker/dockerfile:1.7

FROM golang:1.27-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY pkg/ ./pkg/

ARG VERSION=4.0.0
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -trimpath \
    -ldflags="-s -w -X github.com/aBITnav/cloudsql-edge/internal/version.Version=${VERSION} -X github.com/aBITnav/cloudsql-edge/internal/version.Commit=${COMMIT} -X github.com/aBITnav/cloudsql-edge/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/cloudsql-edge ./cmd/cloudsql-edge

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="cloudsql-edge" \
      org.opencontainers.image.description="Enterprise Serverless HTTP Data API, WebSocket Tunnel & MCP Gateway for Google Cloud SQL" \
      org.opencontainers.image.source="https://github.com/aBITnav/cloudsql-edge" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/cloudsql-edge /usr/local/bin/cloudsql-edge

ENV PORT=8080 \
    CLOUDSQL_EDGE_ENV=production \
    CLOUDSQL_EDGE_LOG_FORMAT=json

EXPOSE 8080
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/cloudsql-edge"]
CMD ["serve"]
