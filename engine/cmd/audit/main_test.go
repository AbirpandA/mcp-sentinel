package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckLoopbackAddr(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8080": true,
		"localhost:8080": true,
		"[::1]:8080":     true,
		"127.0.0.5:9000": true,
		":8080":          false, // all interfaces
		"0.0.0.0:8080":   false,
		"192.168.1.5:80": false,
		"example.com:80": false,
		"127.0.0.1":      false, // missing port
	} {
		err := checkLoopbackAddr(addr)
		if (err == nil) != ok {
			t.Errorf("checkLoopbackAddr(%q) err = %v, want ok=%v", addr, err, ok)
		}
	}
}

// leakyTarget serves /api/secret to any authenticated caller although the
// policy says admin-only: one high-severity BFLA finding.
func leakyTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writePolicy(t *testing.T, baseURL string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roles.yaml")
	body := fmt.Sprintf(`
target: { base_url: %q }
roles:
  admin: { auth: { type: bearer, token: a } }
  user:  { auth: { type: bearer, token: u } }
rules:
  - id: secret
    resource: { kind: rest, method: GET, path: /api/secret }
    expect: { admin: allow, user: deny }
    severity: high
`, baseURL)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// runCLI executes the root command with stdout discarded and returns its error.
func runCLI(t *testing.T, args ...string) error {
	t.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	old := os.Stdout
	os.Stdout = devnull
	defer func() { os.Stdout = old }()
	root := newRoot()
	root.SetArgs(args)
	return root.ExecuteContext(context.Background())
}

func exitCode(err error) int {
	var ee exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.code
	}
	return -1 // a plain error; main() maps it to 2 and prints it
}

func TestRunExitCodes(t *testing.T) {
	srv := leakyTarget(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"high finding fails the default gate", []string{"--policy", writePolicy(t, srv.URL)}, 1},
		{"--fail-on none never fails on findings", []string{"--policy", writePolicy(t, srv.URL), "--fail-on", "none"}, 0},
		{"--fail-on critical ignores a high finding", []string{"--policy", writePolicy(t, srv.URL), "--fail-on", "critical"}, 0},
		{"--fail-on medium includes high", []string{"--policy", writePolicy(t, srv.URL), "--fail-on", "medium"}, 1},
		{"unreachable target is incomplete", []string{"--policy", writePolicy(t, deadURL), "--timeout", "300ms"}, 2},
		{"json output keeps the same exit code", []string{"--policy", writePolicy(t, srv.URL), "--json"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"run", "--no-mcp", "--rps", "0", "--db", filepath.Join(t.TempDir(), "s.db")}, tc.args...)
			err := runCLI(t, args...)
			if got := exitCode(err); got != tc.want {
				t.Errorf("exit code = %d (err %v), want %d", got, err, tc.want)
			}
		})
	}
}

func TestRunRejectsBadFlags(t *testing.T) {
	srv := leakyTarget(t)
	err := runCLI(t, "run", "--policy", writePolicy(t, srv.URL), "--fail-on", "severe", "--db", filepath.Join(t.TempDir(), "s.db"))
	if err == nil || !strings.Contains(err.Error(), "--fail-on") {
		t.Errorf("err = %v, want --fail-on validation error", err)
	}
	err = runCLI(t, "run", "--policy", writePolicy(t, srv.URL), "--log-level", "loud", "--db", filepath.Join(t.TempDir(), "s.db"))
	if err == nil || !strings.Contains(err.Error(), "--log-level") {
		t.Errorf("err = %v, want --log-level validation error", err)
	}
}

func TestServeRefusesUnsafeSetup(t *testing.T) {
	srv := leakyTarget(t)
	if err := runCLI(t, "serve", "--addr", "0.0.0.0:0", "--policy", writePolicy(t, srv.URL)); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("err = %v, want loopback refusal", err)
	}
	if err := runCLI(t, "serve", "--addr", "127.0.0.1:0", "--policy", filepath.Join(t.TempDir(), "missing.yaml")); err == nil || !strings.Contains(err.Error(), "--policy") {
		t.Errorf("err = %v, want missing policy error", err)
	}
}

func TestServeNonLoopbackNeedsExplicitOptIn(t *testing.T) {
	srv := leakyTarget(t)
	pol := writePolicy(t, srv.URL)
	// Without the flag a non-loopback address is still refused.
	if err := runCLI(t, "serve", "--addr", "0.0.0.0:0", "--policy", pol); err == nil || !strings.Contains(err.Error(), "--allow-non-loopback") {
		t.Errorf("err = %v, want refusal that mentions --allow-non-loopback", err)
	}
	if err := checkServeAddr("0.0.0.0:8080", true); err != nil {
		t.Errorf("with --allow-non-loopback, 0.0.0.0 should be accepted: %v", err)
	}
	if err := checkServeAddr("127.0.0.1:8080", false); err != nil {
		t.Errorf("loopback must always be accepted: %v", err)
	}
	if err := checkServeAddr("0.0.0.0", true); err == nil {
		t.Error("a malformed address must still be rejected")
	}
}
