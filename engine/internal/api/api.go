// Package api is the local HTTP + SSE server behind `audit serve`. It lets
// the dashboard (and scripts) start scans, watch them live, browse history,
// download reports and drive the sandbox's demo controls. It only talks JSON
// REST + SSE; it shares no code with the dashboard.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/report"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/scan"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

// RunFunc runs one scan; scan.Run in production, a fake in tests.
type RunFunc func(ctx context.Context, st *store.Store, o scan.Options) (*model.ScanResult, error)

type Config struct {
	Store         *store.Store
	Scan          scan.Options // template for every scan (policy, timeouts, ...)
	SandboxURL    string       // base URL of the demo sandbox; "" disables /api/demo/*
	AllowedOrigin string       // the dashboard origin allowed by CORS, e.g. http://localhost:3000
	Log           *slog.Logger
	RunScan       RunFunc       // defaults to scan.Run
	Heartbeat     time.Duration // SSE keep-alive interval; defaults to 15s
}

type Server struct {
	cfg  Config
	base context.Context // lifetime of background scans
	http *http.Client    // for the demo proxy

	mu      sync.Mutex
	running string          // id of the scan in progress, "" if none
	hubs    map[string]*hub // live scans and failed scans (which are never saved)
	wg      sync.WaitGroup
}

// New creates a server. Scans started through it run until they finish or
// ctx is cancelled; call Wait after cancelling to let them stop.
func New(ctx context.Context, cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.RunScan == nil {
		cfg.RunScan = scan.Run
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 15 * time.Second
	}
	return &Server{
		cfg:  cfg,
		base: ctx,
		http: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		hubs: map[string]*hub{},
	}
}

// Wait blocks until background scans have returned.
func (s *Server) Wait() { s.wg.Wait() }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("POST /api/scans", s.startScan)
	mux.HandleFunc("GET /api/scans", s.listScans)
	mux.HandleFunc("GET /api/scans/{id}", s.getScan)
	mux.HandleFunc("GET /api/scans/{id}/stream", s.stream)
	mux.HandleFunc("GET /api/scans/{id}/report.md", s.reportMarkdown)
	mux.HandleFunc("GET /api/tools", s.tools)
	if s.cfg.SandboxURL != "" {
		for path, a := range demoActions {
			mux.HandleFunc(a.apiMethod+" /api/demo/"+path, s.demo(a))
		}
	}
	return s.cors(mux)
}

// ---- scans -----------------------------------------------------------------

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scan_running": running != "", "scan_id": running})
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Repin bool `json:"repin"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": err.Error()})
			return
		}
	}

	s.mu.Lock()
	if s.running != "" {
		id := s.running
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "scan_running", "id": id})
		return
	}
	id := scan.NewID(time.Now())
	h := newHub()
	s.running = id
	s.hubs[id] = h
	s.wg.Add(1)
	s.mu.Unlock()

	o := s.cfg.Scan
	o.ID = id
	o.Repin = o.Repin || req.Repin
	o.OnEvent = h.publish
	go s.runScan(id, h, o)

	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

func (s *Server) runScan(id string, h *hub, o scan.Options) {
	defer s.wg.Done()
	_, err := s.cfg.RunScan(s.base, s.cfg.Store, o)
	if err != nil {
		s.cfg.Log.Error("scan failed", "scan", id, "err", err)
		h.publish(model.Event{Type: "scan_failed", ScanID: id, Message: err.Error()})
	}
	h.close()

	s.mu.Lock()
	s.running = ""
	if err == nil {
		delete(s.hubs, id) // saved: later readers replay it from the store
	}
	s.mu.Unlock()
}

type scanListItem struct {
	store.ScanSummary
	Status string `json:"status"` // running | done
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	sums, err := s.cfg.Store.ListScans(r.Context(), limit)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := []scanListItem{}
	s.mu.Lock()
	if s.running != "" {
		out = append(out, scanListItem{ScanSummary: store.ScanSummary{ID: s.running, FindingCounts: map[string]int{}}, Status: "running"})
	}
	s.mu.Unlock()
	for _, sum := range sums {
		out = append(out, scanListItem{ScanSummary: sum, Status: "done"})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := s.cfg.Store.GetScan(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		if s.isRunning(id) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "scan_running", "id": id})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) reportMarkdown(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := s.cfg.Store.GetScan(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	var buf bytes.Buffer
	if err := report.Markdown(&buf, res); err != nil {
		s.serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.md"`, id))
	_, _ = w.Write(buf.Bytes())
}

// tools returns the MCP manifest from the most recent saved scan.
func (s *Server) tools(w http.ResponseWriter, r *http.Request) {
	sums, err := s.cfg.Store.ListScans(r.Context(), 1)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if len(sums) == 0 {
		writeJSON(w, http.StatusOK, []model.ToolReport{})
		return
	}
	res, err := s.cfg.Store.GetScan(r.Context(), sums[0].ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res.Tools)
}

func (s *Server) isRunning(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running == id
}

// ---- SSE -------------------------------------------------------------------

// stream sends a scan's events as Server-Sent Events. A live (or failed) scan
// replays what happened so far and then follows it; a saved scan is rebuilt
// from the store. The stream ends after the last event.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.serverError(w, errors.New("streaming unsupported"))
		return
	}

	s.mu.Lock()
	h := s.hubs[id]
	s.mu.Unlock()

	var backlog []model.Event
	var live <-chan model.Event
	if h != nil {
		var unsubscribe func()
		backlog, live, unsubscribe = h.subscribe()
		defer unsubscribe()
	} else {
		res, err := s.cfg.Store.GetScan(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if err != nil {
			s.serverError(w, err)
			return
		}
		backlog = replay(res)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	for _, e := range backlog {
		writeEvent(w, e)
	}
	flusher.Flush()
	if live == nil {
		return
	}

	beat := time.NewTicker(s.cfg.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case e, ok := <-live:
			if !ok {
				writeStreamEnd(w, h, live, id)
				flusher.Flush()
				return
			}
			writeEvent(w, e)
			flusher.Flush()
		case <-beat.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// writeStreamEnd explains why a live stream is ending early. A subscriber
// that fell too far behind is dropped (so it can't stall the scan); it gets a
// stream_lagged event telling it to reconnect, which replays everything.
// A normal end (scan finished or failed) writes nothing extra.
func writeStreamEnd(w io.Writer, h *hub, ch <-chan model.Event, id string) {
	if h.lagged(ch) {
		writeEvent(w, model.Event{Type: "stream_lagged", ScanID: id, Message: "client fell behind; reconnect to replay the scan from the start"})
	}
}

func writeEvent(w io.Writer, e model.Event) {
	data, _ := json.Marshal(e)
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, data)
}

// replay reconstructs the event sequence of a saved scan, in the same order
// scan.Run emits it live.
func replay(r *model.ScanResult) []model.Event {
	evs := []model.Event{{Type: "scan_started", ScanID: r.ID}}
	if r.Target.MCPURL != "" || len(r.Tools) > 0 {
		evs = append(evs, model.Event{Type: "tools_listed", ScanID: r.ID, Message: fmt.Sprintf("%d tools", len(r.Tools))})
	}
	for i := range r.Cells {
		evs = append(evs, model.Event{Type: "cell", ScanID: r.ID, Cell: &r.Cells[i]})
	}
	for i := range r.Findings {
		evs = append(evs, model.Event{Type: "finding", ScanID: r.ID, Finding: &r.Findings[i]})
	}
	return append(evs, model.Event{Type: "scan_finished", ScanID: r.ID, Message: fmt.Sprintf("score %d", r.Score)})
}

// hub fans one scan's events out to any number of subscribers and keeps the
// full history so late subscribers can catch up.
type hub struct {
	mu      sync.Mutex
	events  []model.Event
	subs    map[chan model.Event]struct{}
	dropped map[<-chan model.Event]bool
	buffer  int
	closed  bool
}

const subscriberBuffer = 1024

func newHub() *hub { return newHubWithBuffer(subscriberBuffer) }

func newHubWithBuffer(n int) *hub {
	return &hub{subs: map[chan model.Event]struct{}{}, dropped: map[<-chan model.Event]bool{}, buffer: n}
}

// lagged reports whether ch was closed because its reader fell behind.
func (h *hub) lagged(ch <-chan model.Event) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped[ch]
}

func (h *hub) publish(e model.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.events = append(h.events, e)
	for ch := range h.subs {
		select {
		case ch <- e:
		default: // subscriber too slow: drop it rather than stall the scan
			delete(h.subs, ch)
			h.dropped[ch] = true
			close(ch)
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for ch := range h.subs {
		close(ch)
	}
	h.subs = nil
}

// subscribe returns the events so far and a channel of later ones. The
// channel is nil if the scan has already ended.
func (h *hub) subscribe() ([]model.Event, <-chan model.Event, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	backlog := append([]model.Event(nil), h.events...)
	if h.closed {
		return backlog, nil, func() {}
	}
	ch := make(chan model.Event, h.buffer)
	h.subs[ch] = struct{}{}
	return backlog, ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		delete(h.dropped, ch)
	}
}

// ---- demo proxy ------------------------------------------------------------

type demoAction struct {
	apiMethod, method, path, body string
}

// demoActions is the complete allowlist of sandbox controls the dashboard
// may trigger. Nothing else under /debug is reachable through the API.
var demoActions = map[string]demoAction{
	"rug-pull":   {apiMethod: "POST", method: "POST", path: "/debug/rug-pull"},
	"restore":    {apiMethod: "POST", method: "DELETE", path: "/debug/rug-pull"},
	"patch":      {apiMethod: "POST", method: "POST", path: "/debug/mode", body: `{"mode":"patched"}`},
	"vulnerable": {apiMethod: "POST", method: "POST", path: "/debug/mode", body: `{"mode":"vulnerable"}`},
	"state":      {apiMethod: "GET", method: "GET", path: "/debug/state"},
}

func (s *Server) demo(a demoAction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body io.Reader
		if a.body != "" {
			body = strings.NewReader(a.body)
		}
		req, err := http.NewRequestWithContext(r.Context(), a.method, strings.TrimRight(s.cfg.SandboxURL, "/")+a.path, body)
		if err != nil {
			s.serverError(w, err)
			return
		}
		if a.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := s.http.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "sandbox_unreachable", "message": err.Error()})
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	}
}

// ---- shared ----------------------------------------------------------------

// cors allows the dashboard origin and blocks state-changing requests from
// any other web origin, so a random website can't drive the local engine.
// Requests without an Origin header (curl, scripts, CI) are unaffected.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && origin == s.cfg.AllowedOrigin
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			if allowed {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if origin != "" && !allowed && r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serverError(w http.ResponseWriter, err error) {
	s.cfg.Log.Error("api error", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal", "message": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
