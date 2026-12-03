package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeServer is a scriptable Streamable HTTP endpoint that records the
// headers of every request it sees.
type fakeServer struct {
	mu       sync.Mutex
	requests []http.Header
	methods  []string
	handle   func(w http.ResponseWriter, method string, id json.RawMessage, params json.RawMessage)
}

func (f *fakeServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.requests = append(f.requests, r.Header.Clone())
		f.methods = append(f.methods, req.Method)
		f.mu.Unlock()
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		f.handle(w, req.Method, req.ID, req.Params)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func jsonResult(w http.ResponseWriter, id json.RawMessage, result string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
}

const initResult = `{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"9"}}`

func TestConnectSendsIdentityAndTracksSession(t *testing.T) {
	f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, _ json.RawMessage) {
		if method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-123")
			jsonResult(w, id, initResult)
			return
		}
		jsonResult(w, id, `{"tools":[]}`)
	}}
	srv := f.start(t)
	s, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), map[string]string{"Authorization": "Bearer alice"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Server.Name != "fake" || s.Server.Version != "9" {
		t.Errorf("server info = %+v", s.Server)
	}
	if _, err := s.ListTools(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(f.methods, ","); got != "initialize,notifications/initialized,tools/list" {
		t.Fatalf("methods = %s", got)
	}
	for i, h := range f.requests {
		if h.Get("Authorization") != "Bearer alice" {
			t.Errorf("request %d (%s) missing identity header", i, f.methods[i])
		}
		if !strings.Contains(h.Get("Accept"), "text/event-stream") || !strings.Contains(h.Get("Accept"), "application/json") {
			t.Errorf("request %d Accept = %q", i, h.Get("Accept"))
		}
	}
	if f.requests[0].Get("Mcp-Session-Id") != "" || f.requests[0].Get("MCP-Protocol-Version") != "" {
		t.Error("initialize must not send a session id or protocol version")
	}
	for i := 1; i < len(f.requests); i++ {
		if f.requests[i].Get("Mcp-Session-Id") != "sess-123" {
			t.Errorf("%s did not replay the session id", f.methods[i])
		}
		if f.requests[i].Get("MCP-Protocol-Version") != "2025-06-18" {
			t.Errorf("%s did not send the negotiated protocol version", f.methods[i])
		}
	}
}

func TestSSEResponseSkipsOtherMessages(t *testing.T) {
	f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, _ json.RawMessage) {
		if method == "initialize" {
			jsonResult(w, id, initResult)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":999,\"result\":{}}\n\n") // someone else's id
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\n", id)             // multi-line data
		fmt.Fprint(w, "data: \"result\":{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":\"hi\"}],\"structuredContent\":{\"status\":200}}}\n\n")
	}}
	srv := f.start(t)
	s, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.CallTool(context.Background(), "whoami", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "hi" || res.StructuredContent["status"] != float64(200) {
		t.Errorf("result = %+v", res)
	}
}

func TestListToolsFollowsCursor(t *testing.T) {
	f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, params json.RawMessage) {
		switch {
		case method == "initialize":
			jsonResult(w, id, initResult)
		case strings.Contains(string(params), `"cursor":"p2"`):
			jsonResult(w, id, `{"tools":[{"name":"c"}]}`)
		default:
			jsonResult(w, id, `{"tools":[{"name":"a"},{"name":"b"}],"nextCursor":"p2"}`)
		}
	}}
	srv := f.start(t)
	s, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := s.ListTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name)
	}
	if strings.Join(names, ",") != "a,b,c" {
		t.Errorf("tools = %v", names)
	}
}

func TestErrors(t *testing.T) {
	t.Run("transport status", func(t *testing.T) {
		f := &fakeServer{handle: func(w http.ResponseWriter, _ string, _, _ json.RawMessage) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
		}}
		srv := f.start(t)
		_, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
		var hs *HTTPStatusError
		if !errors.As(err, &hs) || hs.Status != 401 || !strings.Contains(hs.Body, "unauthorized") {
			t.Errorf("err = %v, want HTTPStatusError 401 with body", err)
		}
	})
	t.Run("json-rpc error", func(t *testing.T) {
		f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, _ json.RawMessage) {
			if method == "initialize" {
				jsonResult(w, id, initResult)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Unknown tool"}}`, id)
		}}
		srv := f.start(t)
		s, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.CallTool(context.Background(), "nope", nil)
		var re *RPCError
		if !errors.As(err, &re) || re.Code != -32602 || re.Message != "Unknown tool" {
			t.Errorf("err = %v, want RPCError -32602", err)
		}
	})
	t.Run("sse without matching response", func(t *testing.T) {
		f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, _ json.RawMessage) {
			if method == "initialize" {
				jsonResult(w, id, initResult)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		}}
		srv := f.start(t)
		s, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CallTool(context.Background(), "x", nil); err == nil {
			t.Error("expected an error when the stream ends without our response")
		}
	})
	t.Run("rejected notification", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method == "initialize" {
				jsonResult(w, req.ID, initResult)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()
		_, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), nil)
		var hs *HTTPStatusError
		if !errors.As(err, &hs) || hs.Status != 403 {
			t.Errorf("err = %v, want HTTPStatusError 403 from notifications/initialized", err)
		}
	})
}

func TestAsKeepsSessionButSwapsIdentity(t *testing.T) {
	f := &fakeServer{handle: func(w http.ResponseWriter, method string, id, _ json.RawMessage) {
		if method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-a")
			jsonResult(w, id, initResult)
			return
		}
		jsonResult(w, id, `{"content":[]}`)
	}}
	srv := f.start(t)
	owner, err := NewClient(srv.URL, srv.Client()).Connect(context.Background(), map[string]string{"Authorization": "Bearer alice"})
	if err != nil {
		t.Fatal(err)
	}
	if owner.SessionID() != "sess-a" {
		t.Fatalf("SessionID = %q", owner.SessionID())
	}
	if _, err := owner.As(map[string]string{"Authorization": "Bearer bob"}).CallTool(context.Background(), "whoami", nil); err != nil {
		t.Fatal(err)
	}
	last := f.requests[len(f.requests)-1]
	if last.Get("Authorization") != "Bearer bob" || last.Get("Mcp-Session-Id") != "sess-a" || last.Get("MCP-Protocol-Version") != "2025-06-18" {
		t.Errorf("replayed request headers = %v", last)
	}
	if _, err := owner.CallTool(context.Background(), "whoami", nil); err != nil {
		t.Fatal(err)
	}
	if f.requests[len(f.requests)-1].Get("Authorization") != "Bearer alice" {
		t.Error("As must not change the original session's identity")
	}
}
