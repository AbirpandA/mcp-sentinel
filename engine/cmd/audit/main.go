// Command audit is the MCP Sentinel CLI.
//
//	audit run --policy ../sandbox/roles.yaml
//	audit run --openapi spec.yaml --mcp http://localhost:4000 --policy roles.yaml
//	audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/api"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/report"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/scan"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

// Exit codes: 0 clean, 1 findings at/above --fail-on, 2 scan could not complete.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := newRoot().ExecuteContext(ctx)
	var ee exitError
	switch {
	case errors.As(err, &ee):
		os.Exit(ee.code)
	case err != nil:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "audit",
		Short:         "MCP Sentinel: API & MCP security posture auditor",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newRunCmd(), newServeCmd())
	return root
}

func newRunCmd() *cobra.Command {
	var (
		o        scan.Options
		dbPath   string
		jsonOut  bool
		details  bool
		showInfo bool
		noColor  bool
		failOn   string
		logLevel string
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Pin MCP tools, verify the role matrix and print findings",
		Example: "  audit run --policy ../sandbox/roles.yaml\n" +
			"  audit run --policy roles.yaml --openapi openapi.yaml --mcp http://localhost:4000 --details\n" +
			"  audit run --policy roles.yaml --repin          # accept the current MCP manifest as baseline",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var lvl slog.Level
			if err := lvl.UnmarshalText([]byte(logLevel)); err != nil {
				return fmt.Errorf("--log-level: %w", err)
			}
			o.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

			threshold := model.Severity("")
			if failOn != "none" {
				s, ok := model.ParseSeverity(failOn)
				if !ok {
					return fmt.Errorf("--fail-on must be critical|high|medium|low|info|none")
				}
				threshold = s
			}

			st, err := store.Open(cmd.Context(), dbPath)
			if err != nil {
				return err
			}
			defer st.Close()

			res, err := scan.Run(cmd.Context(), st, o)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			} else {
				report.Print(os.Stdout, res, report.Options{
					Color:    !noColor && isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "",
					Details:  details,
					ShowInfo: showInfo,
				})
				fmt.Fprintf(os.Stdout, "saved to %s (scan %s)\n", dbPath, res.ID)
			}

			if len(res.Errors) > 0 {
				return exitError{2}
			}
			if threshold != "" {
				for _, f := range res.Findings {
					if f.Severity.Rank() >= threshold.Rank() {
						return exitError{1}
					}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	addScanFlags(cmd, &o)
	f.BoolVar(&o.Repin, "repin", false, "replace the pinned MCP baseline with the current manifest")
	f.StringVar(&dbPath, "db", "sentinel.db", "SQLite database path")
	f.BoolVar(&jsonOut, "json", false, "print the full scan result as JSON")
	f.BoolVarP(&details, "details", "d", false, "print expected / observed / remediation per finding")
	f.BoolVar(&showInfo, "show-info", false, "include informational coverage notes in the table")
	f.BoolVar(&noColor, "no-color", false, "disable ANSI colors")
	f.StringVar(&failOn, "fail-on", "high", "exit 1 if any finding is at or above this severity (critical|high|medium|low|info|none)")
	f.StringVar(&logLevel, "log-level", "warn", "debug|info|warn|error")
	return cmd
}

// addScanFlags registers the options shared by run and serve.
func addScanFlags(cmd *cobra.Command, o *scan.Options) {
	f := cmd.Flags()
	f.StringVar(&o.PolicyPath, "policy", "roles.yaml", "test policy file (roles.yaml)")
	f.StringVar(&o.OpenAPIPath, "openapi", "", "OpenAPI spec (default: policy target.openapi)")
	f.StringVar(&o.BaseURL, "base-url", "", "REST base URL (default: policy target.base_url)")
	f.StringVar(&o.MCPURL, "mcp", "", "MCP endpoint or origin (default: policy target.mcp_url)")
	f.BoolVar(&o.NoMCP, "no-mcp", false, "skip MCP inspection and MCP tool rules")
	f.IntVar(&o.Concurrency, "concurrency", 8, "max concurrent checks")
	f.Float64Var(&o.RPS, "rps", 50, "max checks started per second (0 = unlimited)")
	f.DurationVar(&o.Timeout, "timeout", 5*time.Second, "per-request timeout")
}

func newServeCmd() *cobra.Command {
	var (
		o          scan.Options
		addr       string
		dbPath     string
		sandboxURL string
		origin     string
		logLevel   string
		allowAny   bool
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the local API + SSE server used by the dashboard",
		Long: "Serves the MCP Sentinel API on a loopback address (default 127.0.0.1:8080).\n" +
			"Scans are started with POST /api/scans and streamed from /api/scans/{id}/stream.\n" +
			"Pass --sandbox-url to enable the allowlisted /api/demo/* controls for the demo sandbox.",
		Example: "  audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var lvl slog.Level
			if err := lvl.UnmarshalText([]byte(logLevel)); err != nil {
				return fmt.Errorf("--log-level: %w", err)
			}
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
			o.Log = log
			if err := checkServeAddr(addr, allowAny); err != nil {
				return err
			}
			if allowAny {
				log.Warn("listening beyond loopback (--allow-non-loopback): publish the port on 127.0.0.1 only, e.g. in Docker")
			}
			if _, err := os.Stat(o.PolicyPath); err != nil {
				return fmt.Errorf("--policy: %w", err)
			}

			ctx := cmd.Context()
			st, err := store.Open(ctx, dbPath)
			if err != nil {
				return err
			}
			defer st.Close()

			scansCtx, cancelScans := context.WithCancel(ctx)
			defer cancelScans()
			srv := api.New(scansCtx, api.Config{
				Store: st, Scan: o, SandboxURL: sandboxURL, AllowedOrigin: origin, Log: log,
			})
			httpSrv := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "MCP Sentinel API listening on http://%s (policy %s, db %s)\n", ln.Addr(), o.PolicyPath, dbPath)
			if sandboxURL != "" {
				fmt.Fprintf(os.Stderr, "demo controls enabled for sandbox %s\n", sandboxURL)
			}

			errc := make(chan error, 1)
			go func() { errc <- httpSrv.Serve(ln) }()
			select {
			case err := <-errc:
				if !errors.Is(err, http.ErrServerClosed) {
					return err
				}
			case <-ctx.Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shutdownCtx)
			}
			cancelScans()
			srv.Wait()
			return nil
		},
	}
	addScanFlags(cmd, &o)
	f := cmd.Flags()
	f.StringVar(&addr, "addr", "127.0.0.1:8080", "listen address (loopback only)")
	f.StringVar(&dbPath, "db", "sentinel.db", "SQLite database path")
	f.StringVar(&sandboxURL, "sandbox-url", "", "demo sandbox base URL; enables /api/demo/* (e.g. http://localhost:4000)")
	f.StringVar(&origin, "origin", "http://localhost:3000", "dashboard origin allowed by CORS")
	f.StringVar(&logLevel, "log-level", "info", "debug|info|warn|error")
	f.BoolVar(&allowAny, "allow-non-loopback", false, "allow a non-loopback --addr (for containers; publish the port on 127.0.0.1 only)")
	return cmd
}

// checkServeAddr validates --addr: loopback always, anything well-formed only
// with the explicit --allow-non-loopback opt-in (a container must listen on
// its own interface for a published port to reach it).
func checkServeAddr(addr string, allowNonLoopback bool) error {
	if !allowNonLoopback {
		if err := checkLoopbackAddr(addr); err != nil {
			return fmt.Errorf("%w; inside a container, pass --allow-non-loopback and publish the port on 127.0.0.1 only", err)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("--addr %q: %w", addr, err)
	}
	return nil
}

// checkLoopbackAddr refuses to serve on anything but a loopback interface:
// the engine holds tokens for every test role and must never be exposed.
func checkLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--addr %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--addr %q: only loopback addresses (127.0.0.1, ::1, localhost) are allowed", addr)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && !strings.EqualFold(os.Getenv("TERM"), "dumb")
}
