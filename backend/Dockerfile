# ---- build stage ----
FROM golang:1.22-alpine AS build
WORKDIR /src

# Cache deps.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO disabled -> static binary (modernc.org/sqlite is pure Go).
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/wiri ./cmd/wiri

# ---- runtime stage ----
FROM alpine:3.20
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 wiri
WORKDIR /app
COPY --from=build /out/wiri /app/wiri

# Config is bind-mounted; DB lives on a volume.
ENV WIRI_SERVER_DB_PATH=/data/wiri.db
RUN mkdir -p /data && chown -R wiri:wiri /data
USER wiri
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/health || exit 1

ENTRYPOINT ["/app/wiri", "--config", "/app/config.yaml"]
