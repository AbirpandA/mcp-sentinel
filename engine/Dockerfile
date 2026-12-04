# MCP Sentinel engine: the `audit` CLI and local API in a small image.
# Use it against the demo stack (compose.yaml) or against your own API:
#   docker build -t mcp-sentinel/engine engine
#   docker run --rm -v "$PWD:/policy" mcp-sentinel/engine run --policy /policy/roles.yaml
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Pure-Go SQLite (modernc.org/sqlite), so a static binary with no CGO.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/audit ./cmd/audit

FROM alpine:3.21
RUN adduser -D -u 10001 audit && mkdir /data && chown audit /data
COPY --from=build /out/audit /usr/local/bin/audit
USER audit
# Scan history and tool baselines (sentinel.db) are written here; mount a volume to keep them.
WORKDIR /data
ENTRYPOINT ["audit"]
CMD ["--help"]
