// Command audit is the MCP Sentinel CLI.
//
//	audit run --policy ../sandbox/roles.yaml
//	audit run --openapi spec.yaml --mcp http://localhost:4000 --policy roles.yaml
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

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
	root.AddCommand(newRunCmd())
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
	f.StringVar(&o.PolicyPath, "policy", "roles.yaml", "test policy file (roles.yaml)")
	f.StringVar(&o.OpenAPIPath, "openapi", "", "OpenAPI spec (default: policy target.openapi)")
	f.StringVar(&o.BaseURL, "base-url", "", "REST base URL (default: policy target.base_url)")
	f.StringVar(&o.MCPURL, "mcp", "", "MCP endpoint or origin (default: policy target.mcp_url)")
	f.BoolVar(&o.NoMCP, "no-mcp", false, "skip MCP inspection and MCP tool rules")
	f.BoolVar(&o.Repin, "repin", false, "replace the pinned MCP baseline with the current manifest")
	f.IntVar(&o.Concurrency, "concurrency", 8, "max concurrent checks")
	f.Float64Var(&o.RPS, "rps", 50, "max checks started per second (0 = unlimited)")
	f.DurationVar(&o.Timeout, "timeout", 5*time.Second, "per-request timeout")
	f.StringVar(&dbPath, "db", "sentinel.db", "SQLite database path")
	f.BoolVar(&jsonOut, "json", false, "print the full scan result as JSON")
	f.BoolVarP(&details, "details", "d", false, "print expected / observed / remediation per finding")
	f.BoolVar(&showInfo, "show-info", false, "include informational coverage notes in the table")
	f.BoolVar(&noColor, "no-color", false, "disable ANSI colors")
	f.StringVar(&failOn, "fail-on", "high", "exit 1 if any finding is at or above this severity (critical|high|medium|low|info|none)")
	f.StringVar(&logLevel, "log-level", "warn", "debug|info|warn|error")
	return cmd
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && !strings.EqualFold(os.Getenv("TERM"), "dumb")
}
