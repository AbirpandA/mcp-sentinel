// Package mcp is a minimal Model Context Protocol client for the Streamable
// HTTP transport. It supports JSON and SSE responses and keeps one session
// per identity so authorization is evaluated per caller.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

const (
	ProtocolVersion = "2025-06-18"
	maxBody         = 4 << 20
)

type Client struct {
	URL    string
	HTTP   *http.Client
	nextID atomic.Int64
}

func NewClient(url string, httpClient *http.Client) *Client {
	return &Client{URL: url, HTTP: httpClient}
}

// HTTPStatusError is returned when the transport itself rejects the request
// (e.g. 401 on /mcp). Callers treat 401/403 as an authorization denial.
type HTTPStatusError struct {
	Status int
	Body   string
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("mcp transport returned HTTP %d: %s", e.Status, e.Body)
}

type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("json-rpc error %d: %s", e.Code, e.Message) }

type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

type Content struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

type CallResult struct {
	IsError           bool           `json:"isError"`
	Content           []Content      `json:"content"`
	StructuredContent map[string]any `json:"structuredContent,omitempty"`
}

type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Session is an initialized connection bound to one identity's headers.
type Session struct {
	c         *Client
	headers   map[string]string
	sessionID string
	proto     string
	Server    ServerInfo
}

// Connect performs the initialize handshake with the given identity headers.
func (c *Client) Connect(ctx context.Context, headers map[string]string) (*Session, error) {
	s := &Session{c: c, headers: headers}
	var res struct {
		ProtocolVersion string     `json:"protocolVersion"`
		ServerInfo      ServerInfo `json:"serverInfo"`
	}
	params := map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-sentinel", "version": "0.1.0"},
	}
	if err := s.call(ctx, "initialize", params, &res); err != nil {
		return nil, err
	}
	s.proto = res.ProtocolVersion
	s.Server = res.ServerInfo
	if err := s.notify(ctx, "notifications/initialized"); err != nil {
		return nil, err
	}
	return s, nil
}

// SessionID is the Mcp-Session-Id the server issued, or "" for stateless servers.
func (s *Session) SessionID() string { return s.sessionID }

// As returns a copy of the session that sends different identity headers but
// the same session id and protocol version. Used to test whether a server
// binds sessions to the principal that created them.
func (s *Session) As(headers map[string]string) *Session {
	c := *s
	c.headers = headers
	return &c
}

// ListTools returns every tool, following pagination cursors.
func (s *Session) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var res struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := s.call(ctx, "tools/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, errors.New("tools/list: too many pages")
}

func (s *Session) CallTool(ctx context.Context, name string, args map[string]any) (*CallResult, error) {
	var res CallResult
	if err := s.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (s *Session) newRequest(ctx context.Context, payload any) (*http.Request, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if s.proto != "" {
		req.Header.Set("MCP-Protocol-Version", s.proto)
	}
	if s.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", s.sessionID)
	}
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

func (s *Session) notify(ctx context.Context, method string) error {
	req, err := s.newRequest(ctx, map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	resp, err := s.c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode >= 300 {
		return &HTTPStatusError{Status: resp.StatusCode}
	}
	return nil
}

func (s *Session) call(ctx context.Context, method string, params any, out any) error {
	id := s.c.nextID.Add(1)
	req, err := s.newRequest(ctx, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return err
	}
	resp, err := s.c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		s.sessionID = sid
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &HTTPStatusError{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}

	raw, err := readMessage(resp, id)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%s: decode response: %w", method, err)
	}
	if env.Error != nil {
		return env.Error
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return fmt.Errorf("%s: decode result: %w", method, err)
	}
	return nil
}

// readMessage returns the JSON-RPC response with the given id, from either a
// plain JSON body or an SSE stream.
func readMessage(resp *http.Response, id int64) ([]byte, error) {
	body := io.LimitReader(resp.Body, maxBody)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return io.ReadAll(body)
	}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), maxBody)
	var data strings.Builder
	flush := func() ([]byte, bool) {
		defer data.Reset()
		if data.Len() == 0 {
			return nil, false
		}
		msg := []byte(data.String())
		var probe struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(msg, &probe) == nil && string(probe.ID) == fmt.Sprint(id) {
			return msg, true
		}
		return nil, false
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if msg, ok := flush(); ok {
				return msg, nil
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if msg, ok := flush(); ok {
		return msg, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("SSE stream ended without a response")
}
