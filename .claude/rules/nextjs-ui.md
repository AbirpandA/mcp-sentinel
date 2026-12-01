---
paths:
  - "dashboard/**"
---
- Minimalist dark-mode Control Room aesthetic (high-contrast red/green matrix cells, muted slate surfaces).
- Consume live scan events via native `EventSource` (SSE) from `http://localhost:8080`.
- Keep components modular; no inline mock data once the Go API endpoint exists.
