package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/scan"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeScan emits started + one cell, then waits on gate before emitting a
// finding, saving the result and emitting scan_finished, like scan.Run does.
type fakeScan struct {
	gate    chan struct{}
	started chan string
	mu      sync.Mutex
	opts    []scan.Options
	fail    error
}

func newFakeScan() *fakeScan {
	return &fakeScan{gate: make(chan struct{}), started: make(chan string, 10)}
}

func (f *fakeScan) run(ctx context.Context, st *store.Store, o scan.Options) (*model.ScanResult, error) {
	f.mu.Lock()
	f.opts = append(f.opts, o)
	f.mu.Unlock()
	if f.fail != nil {
		f.started <- o.ID
		return nil, f.fail
	}
	cell := model.Cell{RuleID: "r1", Resource: "GET /x", Role: "user_b", Expected: "deny", Status: 200, Verdict: model.Fail}
	finding := model.Finding{ID: "AUTHZ-r1-user_b", Severity: model.High, OwaspMcpID: "MCP07", Category: model.CatAuthz,
		Title: "user_b permitted on GET /x", Expected: "deny", Observed: "200", RemediationSnippet: "fix", RuleID: "r1", Role: "user_b"}
	o.OnEvent(model.Event{Type: "scan_started", ScanID: o.ID})
	o.OnEvent(model.Event{Type: "cell", ScanID: o.ID, Cell: &cell})
	f.started <- o.ID
	select {
	case <-f.gate:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	o.OnEvent(model.Event{Type: "finding", ScanID: o.ID, Finding: &finding})
	now := time.Now().UTC()
	res := &model.ScanResult{ID: o.ID, StartedAt: now, FinishedAt: now, Score: 90, Grade: "A", Roles: []string{"user_b"},
		Cells: []model.Cell{cell}, Findings: []model.Finding{finding}, Tools: []model.ToolReport{{Name: "whoami", SHA256: "abc", Status: model.ToolMatch}},
		OwaspSummary: map[string]int{"MCP07": 1}}
	if err := st.SaveScan(ctx, res); err != nil {
		return res, err
	}
	o.OnEvent(model.Event{Type: "scan_finished", ScanID: o.ID, Message: "score 90"})
	return res, nil
}

type harness struct {
	srv     *httptest.Server
	api     *Server
	scan    *fakeScan
	store   *store.Store
	sandbox *httptest.Server
	hits    chan string // "METHOD path body" seen by the fake sandbox
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{scan: newFakeScan(), store: st, hits: make(chan string, 10)}
	h.sandbox = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.hits <- strings.TrimSpace(r.Method + " " + r.URL.Path + " " + string(b))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	h.api = New(ctx, Config{
		Store: st, Scan: scan.Options{PolicyPath: "roles.yaml"}, SandboxURL: h.sandbox.URL,
		AllowedOrigin: "http://localhost:3000", Log: quiet, RunScan: h.scan.run, Heartbeat: 50 * time.Millisecond,
	})
	h.srv = httptest.NewServer(h.api.Handler())
	t.Cleanup(func() {
		h.srv.Close()
		cancel()
		h.api.Wait()
		h.sandbox.Close()
		st.Close()
	})
	return h
}

func (h *harness) do(t *testing.T, method, path, body string, hdr ...string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	var v T
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// startScan POSTs a scan and waits until the fake scan has emitted its first events.
func (h *harness) startScan(t *testing.T, body string) string {
	t.Helper()
	resp := h.do(t, "POST", "/api/scans", body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/scans = %d", resp.StatusCode)
	}
	id := decode[map[string]string](t, resp)["id"]
	select {
	case got := <-h.scan.started:
		if got != id {
			t.Fatalf("scan ran with id %q, API returned %q", got, id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan never started")
	}
	return id
}

type sse struct{ event, data string }

// readSSE reads events until the stream closes or n events arrive.
func readSSE(t *testing.T, body io.Reader, n int) []sse {
	t.Helper()
	var out []sse
	sc := bufio.NewScanner(body)
	var cur sse
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			cur.event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		case line == "" && cur.event != "":
			out = append(out, cur)
			cur = sse{}
			if len(out) == n {
				return out
			}
		}
	}
	return out
}

func eventTypes(evs []sse) string {
	var ts []string
	for _, e := range evs {
		ts = append(ts, e.event)
	}
	return strings.Join(ts, ",")
}

func TestStartScanAndRejectConcurrentScan(t *testing.T) {
	h := newHarness(t)
	id := h.startScan(t, `{"repin":true}`)
	if !strings.HasPrefix(id, "scan-") {
		t.Errorf("id = %q", id)
	}
	if o := h.scan.opts[0]; !o.Repin || o.PolicyPath != "roles.yaml" || o.ID != id {
		t.Errorf("scan options = %+v", o)
	}

	resp := h.do(t, "POST", "/api/scans", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second POST = %d, want 409", resp.StatusCode)
	}
	if body := decode[map[string]string](t, resp); body["error"] != "scan_running" || body["id"] != id {
		t.Errorf("409 body = %v", body)
	}

	health := decode[map[string]any](t, h.do(t, "GET", "/api/health", ""))
	if health["scan_running"] != true {
		t.Errorf("health = %v", health)
	}
	list := decode[[]map[string]any](t, h.do(t, "GET", "/api/scans", ""))
	if len(list) != 1 || list[0]["id"] != id || list[0]["status"] != "running" {
		t.Errorf("list while running = %v", list)
	}
	if r := h.do(t, "GET", "/api/scans/"+id, ""); r.StatusCode != http.StatusConflict {
		t.Errorf("GET running scan = %d, want 409", r.StatusCode)
	}

	close(h.scan.gate)
	h.api.Wait()
	if r := h.do(t, "POST", "/api/scans", ""); r.StatusCode != http.StatusAccepted {
		t.Errorf("POST after finish = %d, want 202", r.StatusCode)
	}
}

func TestStreamReplaysBacklogThenLiveEvents(t *testing.T) {
	h := newHarness(t)
	id := h.startScan(t, "")

	resp := h.do(t, "GET", "/api/scans/"+id+"/stream", "")
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content-type = %q", ct)
	}
	backlog := readSSE(t, resp.Body, 2) // emitted before we connected
	if eventTypes(backlog) != "scan_started,cell" {
		t.Fatalf("backlog = %s", eventTypes(backlog))
	}
	var cellEv model.Event
	if err := json.Unmarshal([]byte(backlog[1].data), &cellEv); err != nil || cellEv.Cell == nil || cellEv.Cell.Role != "user_b" {
		t.Errorf("cell event = %s (%v)", backlog[1].data, err)
	}

	close(h.scan.gate)
	rest := readSSE(t, resp.Body, 0) // live events, then the server closes the stream
	if eventTypes(rest) != "finding,scan_finished" {
		t.Errorf("live = %s", eventTypes(rest))
	}
}

func TestStreamOfFinishedScanIsRebuiltFromStore(t *testing.T) {
	h := newHarness(t)
	id := h.startScan(t, "")
	close(h.scan.gate)
	h.api.Wait()

	resp := h.do(t, "GET", "/api/scans/"+id+"/stream", "")
	evs := readSSE(t, resp.Body, 0)
	if got := eventTypes(evs); got != "scan_started,tools_listed,cell,finding,scan_finished" {
		t.Errorf("replay = %s", got)
	}
	var fin model.Event
	_ = json.Unmarshal([]byte(evs[len(evs)-1].data), &fin)
	if fin.ScanID != id || !strings.Contains(fin.Message, "90") {
		t.Errorf("finished event = %+v", fin)
	}

	if r := h.do(t, "GET", "/api/scans/scan-missing/stream", ""); r.StatusCode != http.StatusNotFound {
		t.Errorf("stream of unknown scan = %d", r.StatusCode)
	}
}

func TestStreamSendsHeartbeats(t *testing.T) {
	h := newHarness(t)
	id := h.startScan(t, "")
	resp := h.do(t, "GET", "/api/scans/"+id+"/stream", "")
	sc := bufio.NewScanner(resp.Body)
	deadline := time.After(2 * time.Second)
	got := make(chan bool, 1)
	go func() {
		for sc.Scan() {
			if sc.Text() == ": ping" {
				got <- true
				return
			}
		}
	}()
	select {
	case <-got:
	case <-deadline:
		t.Error("no heartbeat comment received")
	}
	close(h.scan.gate)
}

func TestFailedScanIsReportedOnStream(t *testing.T) {
	h := newHarness(t)
	h.scan.fail = errors.New("policy roles.yaml: no roles defined")
	id := h.startScan(t, "")
	h.api.Wait()

	evs := readSSE(t, h.do(t, "GET", "/api/scans/"+id+"/stream", "").Body, 0)
	if eventTypes(evs) != "scan_failed" || !strings.Contains(evs[0].data, "no roles defined") {
		t.Errorf("events = %v", evs)
	}
	if r := h.do(t, "POST", "/api/scans", ""); r.StatusCode != http.StatusAccepted {
		t.Errorf("a failed scan must not block the next one: %d", r.StatusCode)
	}
}

func TestHistoryScanAndReportEndpoints(t *testing.T) {
	h := newHarness(t)
	id := h.startScan(t, "")
	close(h.scan.gate)
	h.api.Wait()

	list := decode[[]map[string]any](t, h.do(t, "GET", "/api/scans", ""))
	if len(list) != 1 || list[0]["id"] != id || list[0]["status"] != "done" || list[0]["score"] != float64(90) {
		t.Errorf("history = %v", list)
	}

	res := decode[model.ScanResult](t, h.do(t, "GET", "/api/scans/"+id, ""))
	if res.ID != id || len(res.Findings) != 1 {
		t.Errorf("scan = %+v", res)
	}
	if r := h.do(t, "GET", "/api/scans/scan-missing", ""); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown scan = %d", r.StatusCode)
	}

	rep := h.do(t, "GET", "/api/scans/"+id+"/report.md", "")
	body, _ := io.ReadAll(rep.Body)
	if rep.StatusCode != 200 || !strings.HasPrefix(rep.Header.Get("Content-Type"), "text/markdown") ||
		!strings.Contains(rep.Header.Get("Content-Disposition"), id+".md") || !strings.Contains(string(body), "# MCP Sentinel audit report") {
		t.Errorf("report = %d %v\n%s", rep.StatusCode, rep.Header, body)
	}

	tools := decode[[]model.ToolReport](t, h.do(t, "GET", "/api/tools", ""))
	if len(tools) != 1 || tools[0].Name != "whoami" {
		t.Errorf("tools = %+v", tools)
	}
}

func TestToolsEmptyBeforeFirstScan(t *testing.T) {
	h := newHarness(t)
	resp := h.do(t, "GET", "/api/tools", "")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || strings.TrimSpace(string(body)) != "[]" {
		t.Errorf("tools = %d %s", resp.StatusCode, body)
	}
}

func TestDemoProxyIsAllowlisted(t *testing.T) {
	h := newHarness(t)
	cases := map[string]string{
		"POST /api/demo/rug-pull":   "POST /debug/rug-pull",
		"POST /api/demo/restore":    "DELETE /debug/rug-pull",
		"POST /api/demo/patch":      `POST /debug/mode {"mode":"patched"}`,
		"POST /api/demo/vulnerable": `POST /debug/mode {"mode":"vulnerable"}`,
		"GET /api/demo/state":       "GET /debug/state",
	}
	for call, want := range cases {
		parts := strings.SplitN(call, " ", 2)
		resp := h.do(t, parts[0], parts[1], "")
		if resp.StatusCode != 201 {
			t.Errorf("%s = %d, want sandbox status 201", call, resp.StatusCode)
		}
		select {
		case got := <-h.hits:
			if got != want {
				t.Errorf("%s reached sandbox as %q, want %q", call, got, want)
			}
		case <-time.After(time.Second):
			t.Errorf("%s never reached the sandbox", call)
		}
	}

	for _, call := range []string{"POST /api/demo/toggles", "POST /api/demo/../debug/toggles", "GET /api/demo/rug-pull", "POST /api/demo/state"} {
		parts := strings.SplitN(call, " ", 2)
		resp := h.do(t, parts[0], parts[1], `{"bolaInvoice":false}`)
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 404/405", call, resp.StatusCode)
		}
	}
	select {
	case got := <-h.hits:
		t.Errorf("disallowed call reached the sandbox: %q", got)
	default:
	}
}

func TestCORSAllowsOnlyDashboardOrigin(t *testing.T) {
	h := newHarness(t)
	ok := h.do(t, "GET", "/api/scans", "", "Origin", "http://localhost:3000")
	if got := ok.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("allowed origin header = %q", got)
	}
	evil := h.do(t, "GET", "/api/scans", "", "Origin", "http://evil.example")
	if got := evil.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("foreign origin got ACAO %q", got)
	}
	pre := h.do(t, "OPTIONS", "/api/scans", "", "Origin", "http://localhost:3000", "Access-Control-Request-Method", "POST")
	if pre.StatusCode != http.StatusNoContent || !strings.Contains(pre.Header.Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("preflight = %d %v", pre.StatusCode, pre.Header)
	}
	// A cross-origin POST from a foreign site must not start a scan.
	if r := h.do(t, "POST", "/api/scans", "", "Origin", "http://evil.example"); r.StatusCode != http.StatusForbidden {
		t.Errorf("foreign-origin POST = %d, want 403", r.StatusCode)
	}
}

func TestDemoDisabledWithoutSandboxURL(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := New(context.Background(), Config{Store: st, Log: quiet, RunScan: newFakeScan().run})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/demo/rug-pull", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("demo without sandbox = %d, want 404", resp.StatusCode)
	}
}

func TestHubDropsSlowSubscriberAndReportsLag(t *testing.T) {
	h := newHubWithBuffer(2)
	_, ch, unsubscribe := h.subscribe()
	defer unsubscribe()
	for i := 0; i < 5; i++ { // nobody reads: buffer of 2 overflows
		h.publish(model.Event{Type: "cell"})
	}
	n := 0
	for range ch {
		n++
	}
	if n != 2 {
		t.Errorf("received %d buffered events before the drop, want 2", n)
	}
	if !h.lagged(ch) {
		t.Error("a dropped subscriber must be reported as lagged, not as a finished scan")
	}

	_, ch2, _ := h.subscribe()
	h.close()
	for range ch2 {
	}
	if h.lagged(ch2) {
		t.Error("a subscriber closed because the scan ended is not lagged")
	}
}

func TestStreamTellsLaggingClientToReconnect(t *testing.T) {
	var buf strings.Builder
	h := newHubWithBuffer(2)
	_, ch, _ := h.subscribe()
	for i := 0; i < 5; i++ {
		h.publish(model.Event{Type: "cell", ScanID: "scan-x"})
	}
	for range ch {
	}
	writeStreamEnd(&buf, h, ch, "scan-x")
	if !strings.Contains(buf.String(), "event: stream_lagged") || !strings.Contains(buf.String(), "reconnect") {
		t.Errorf("end of stream = %q", buf.String())
	}
	buf.Reset()
	h2 := newHubWithBuffer(2)
	_, ch2, _ := h2.subscribe()
	h2.close()
	writeStreamEnd(&buf, h2, ch2, "scan-x")
	if buf.Len() != 0 {
		t.Errorf("normal end wrote %q", buf.String())
	}
}
