// Package report renders a ScanResult for the terminal.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

type Options struct {
	Color    bool
	Details  bool // print expected / observed / remediation for each finding
	ShowInfo bool
}

const (
	reset  = "\x1b[0m"
	red    = "\x1b[31m"
	green  = "\x1b[32m"
	yellow = "\x1b[33m"
	cyan   = "\x1b[36m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
)

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + reset
}

// SortFindings orders by severity (worst first), then id.
func SortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if a, b := fs[i].Severity.Rank(), fs[j].Severity.Rank(); a != b {
			return a > b
		}
		return fs[i].ID < fs[j].ID
	})
}

func Print(w io.Writer, r *model.ScanResult, o Options) {
	p := painter{o.Color}
	fmt.Fprintf(w, "%s  %s\n", p.c(bold, "MCP Sentinel scan"), r.ID)
	fmt.Fprintf(w, "target   %s", r.Target.BaseURL)
	if r.Target.MCPURL != "" {
		fmt.Fprintf(w, "   mcp %s", r.Target.MCPURL)
	}
	fmt.Fprintf(w, "\npolicy   %s\nduration %s\n\n", r.Target.Policy, r.FinishedAt.Sub(r.StartedAt).Round(1e6))

	if len(r.Tools) > 0 {
		fmt.Fprintln(w, p.c(bold, "MCP MANIFEST (SHA-256 pinning)"))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "TOOL\tSHA256\tPINNED\tSTATUS")
		for _, t := range r.Tools {
			st := string(t.Status)
			switch t.Status {
			case model.ToolMatch, model.ToolPinned:
				st = p.c(green, st)
			case model.ToolDrift:
				st = p.c(red, st)
			default:
				st = p.c(yellow, st)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.Name, short(t.SHA256), short(t.PinnedSHA256), st)
		}
		tw.Flush()
		fmt.Fprintln(w)
	}

	if len(r.Cells) > 0 {
		fmt.Fprintln(w, p.c(bold, "PERMISSION MATRIX")+p.c(dim, "   (expected/observed status; ✔ pass ✘ fail ! error)"))
		printMatrix(w, r, p)
		fmt.Fprintln(w)
	}

	var shown, info []model.Finding
	for _, f := range r.Findings {
		if f.Severity == model.Info && !o.ShowInfo {
			info = append(info, f)
			continue
		}
		shown = append(shown, f)
	}
	fmt.Fprintln(w, p.c(bold, fmt.Sprintf("FINDINGS (%d)", len(shown))))
	if len(shown) == 0 {
		fmt.Fprintln(w, p.c(green, "No policy violations or integrity issues."))
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tOWASP\tID\tROLE\tISSUE")
		for _, f := range shown {
			role := f.Role
			if role == "" {
				role = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", sev(p, f.Severity), f.OwaspMcpID, f.ID, role, f.Title)
		}
		tw.Flush()
	}
	if len(info) > 0 {
		fmt.Fprintln(w, p.c(dim, fmt.Sprintf("+ %d informational coverage note(s); use --show-info to list them", len(info))))
	}

	if o.Details {
		for _, f := range shown {
			fmt.Fprintf(w, "\n%s %s  %s\n", sev(p, f.Severity), p.c(bold, f.ID), f.Title)
			fmt.Fprintf(w, "  %s %s\n", p.c(cyan, "expected:"), indent(f.Expected))
			fmt.Fprintf(w, "  %s %s\n", p.c(cyan, "observed:"), indent(f.Observed))
			if ev := f.Evidence; ev != nil {
				if len(ev.RowsForeign) > 0 {
					fmt.Fprintf(w, "  %s %s\n", p.c(cyan, "foreign rows:"), strings.Join(ev.RowsForeign, ", "))
				}
				if len(ev.Hop) > 0 {
					steps := make([]string, len(ev.Hop))
					for i, h := range ev.Hop {
						steps[i] = h.Hop + ": " + h.Identity
					}
					fmt.Fprintf(w, "  %s %s\n", p.c(cyan, "hop:"), strings.Join(steps, " → "))
				}
			}
			fmt.Fprintf(w, "  %s\n%s\n", p.c(cyan, "remediation:"), prefixLines(f.RemediationSnippet, "    "))
		}
	}

	if len(r.Errors) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.c(yellow, "ERRORS"))
		for _, e := range r.Errors {
			fmt.Fprintln(w, "  "+e)
		}
	}

	fmt.Fprintln(w)
	scoreColor := green
	if r.Score < 50 {
		scoreColor = red
	} else if r.Score < 80 {
		scoreColor = yellow
	}
	scoreText := fmt.Sprintf("%d/100 (%s)", r.Score, r.Grade)
	if r.Grade == "INCOMPLETE" {
		scoreColor = yellow
		scoreText = fmt.Sprintf("n/a (INCOMPLETE: %d error(s); results are not a clean bill of health)", len(r.Errors))
	}
	fmt.Fprintf(w, "%s %s", p.c(bold, "POSTURE SCORE"), p.c(scoreColor, scoreText))
	if len(r.OwaspSummary) > 0 {
		ids := make([]string, 0, len(r.OwaspSummary))
		for id := range r.OwaspSummary {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = fmt.Sprintf("%s×%d", id, r.OwaspSummary[id])
		}
		fmt.Fprintf(w, "   %s", strings.Join(parts, "  "))
	}
	fmt.Fprintln(w)
}

func printMatrix(w io.Writer, r *model.ScanResult, p painter) {
	type row struct {
		rule, resource string
		cells          map[string]model.Cell
	}
	var rows []*row
	idx := map[string]*row{}
	for _, c := range r.Cells {
		rw, ok := idx[c.RuleID]
		if !ok {
			rw = &row{rule: c.RuleID, resource: c.Resource, cells: map[string]model.Cell{}}
			idx[c.RuleID] = rw
			rows = append(rows, rw)
		}
		rw.cells[c.Role] = c
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprint(tw, "RULE\tRESOURCE")
	for _, role := range r.Roles {
		fmt.Fprint(tw, "\t"+strings.ToUpper(role))
	}
	fmt.Fprintln(tw)
	for _, rw := range rows {
		fmt.Fprintf(tw, "%s\t%s", rw.rule, rw.resource)
		for _, role := range r.Roles {
			c, ok := rw.cells[role]
			if !ok {
				fmt.Fprint(tw, "\t"+p.c(dim, "    -       "))
				continue
			}
			obs := "---"
			if c.Status != 0 {
				obs = fmt.Sprint(c.Status)
			}
			text := fmt.Sprintf("%-5s/%s", c.Expected, obs)
			switch c.Verdict {
			case model.Pass:
				text = p.c(green, "✔ "+text)
			case model.Fail:
				text = p.c(red, "✘ "+text)
			default:
				text = p.c(yellow, "! "+text)
			}
			fmt.Fprint(tw, "\t"+text)
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()
}

func sev(p painter, s model.Severity) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(string(s)))
	switch s {
	case model.Critical:
		return p.c(bold+red, label)
	case model.High:
		return p.c(red, label)
	case model.Medium:
		return p.c(yellow, label)
	}
	return p.c(dim, label)
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "-"
	}
	return h
}

func indent(s string) string { return strings.ReplaceAll(s, "\n", "\n            ") }

func prefixLines(s, pre string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n")
}
