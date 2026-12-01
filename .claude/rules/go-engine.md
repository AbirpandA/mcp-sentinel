---
paths:
  - "engine/**"
---
- Use Go standard library (`net/http`, `log/slog`) + `cobra` for CLI + `modernc.org/sqlite` (no CGO).
- Use bounded worker pools (errgroup or semaphore channel) for concurrent policy checks.
- Always pass `context.Context` with explicit timeouts on outbound HTTP/MCP calls.