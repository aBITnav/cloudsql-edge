package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

type gateFileReport struct {
	File   string                 `json:"file"`
	Report guardrails.LintReport  `json:"report"`
}

// runGate implements `cloudsql-edge gate` (PR SQL Regression Gate for CI/CD).
func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	pattern := fs.String("files", "", "Glob pattern or comma-separated SQL file paths to check (e.g. 'migrations/*.sql')")
	dialect := fs.String("dialect", "postgres", "Target SQL dialect: postgres | mysql | sqlserver")
	failOn := fs.String("fail-on", "error", "Minimum issue severity that fails CI: critical | error | warn | info")
	baselinePath := fs.String("baseline", "", "Optional JSON file of EXPLAIN PlanRegression entries from GET /v1/plans/regressions")
	markdown := fs.Bool("markdown", false, "Emit Markdown summary suitable for GitHub PR comments")
	asJSON := fs.Bool("json", false, "Emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*pattern) == "" && fs.NArg() == 0 {
		return errors.New("provide --files '<glob>' or positional SQL file paths")
	}

	var files []string
	if strings.TrimSpace(*pattern) != "" {
		for _, p := range strings.Split(*pattern, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			matches, err := filepath.Glob(p)
			if err != nil {
				return fmt.Errorf("invalid glob %q: %w", p, err)
			}
			files = append(files, matches...)
		}
	}
	files = append(files, fs.Args()...)

	if len(files) == 0 {
		fmt.Println("cloudsql-edge gate: no SQL files matched; skipping.")
		return nil
	}

	engKind := config.EngineKind(strings.ToLower(strings.TrimSpace(*dialect)))
	threshold := severityRank(*failOn)

	planRegressions := map[string]guardrails.PlanRegression{}
	if strings.TrimSpace(*baselinePath) != "" {
		rawBase, err := os.ReadFile(*baselinePath)
		if err != nil {
			return fmt.Errorf("read baseline %q: %w", *baselinePath, err)
		}
		var list []guardrails.PlanRegression
		if err := json.Unmarshal(rawBase, &list); err != nil {
			var wrapped struct {
				Regressions []guardrails.PlanRegression `json:"regressions"`
			}
			if err2 := json.Unmarshal(rawBase, &wrapped); err2 != nil {
				return fmt.Errorf("parse baseline JSON %q: %w", *baselinePath, err)
			}
			list = wrapped.Regressions
		}
		for _, r := range list {
			planRegressions[r.FingerprintID] = r
		}
	}

	var reports []gateFileReport
	failed := false
	totalIssues := 0

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read %q: %w", f, err)
		}
		// Split multi-statement migration files on top-level semicolons so each statement is linted accurately.
		stmts := splitSQLStatements(string(raw))
		agg := guardrails.LintReport{Valid: true, Issues: []guardrails.LintIssue{}}
		for _, stmt := range stmts {
			rep := guardrails.LintSQL(stmt, engKind)
			if !rep.Valid {
				agg.Valid = false
			}
			for _, iss := range rep.Issues {
				if iss.Code == "MULTI_STATEMENT" {
					continue
				}
				agg.Issues = append(agg.Issues, iss)
				totalIssues++
				if severityRank(iss.Severity) >= threshold {
					failed = true
				}
			}
			if len(planRegressions) > 0 {
				fpID := audit.FingerprintHash(audit.FingerprintSQL(stmt))
				if reg, hit := planRegressions[fpID]; hit {
					sev := reg.Severity
					if sev == "" {
						sev = "error"
					}
					agg.Issues = append(agg.Issues, guardrails.LintIssue{
						Code:       "PLAN_REGRESSION",
						Severity:   sev,
						Message:    fmt.Sprintf("EXPLAIN regression detected for %s: %s", fpID, reg.Reason),
						Suggestion: "Inspect GET /v1/plans/regressions and add a covering index before merging.",
					})
					totalIssues++
					if severityRank(sev) >= threshold {
						failed = true
					}
				}
			}
		}
		reports = append(reports, gateFileReport{File: f, Report: agg})
	}

	switch {
	case *asJSON:
		b, _ := json.MarshalIndent(map[string]any{
			"passed":       !failed,
			"files_checked": len(reports),
			"total_issues": totalIssues,
			"reports":      reports,
		}, "", "  ")
		fmt.Println(string(b))
	case *markdown:
		fmt.Print(renderGateMarkdown(reports, !failed))
	default:
		for _, r := range reports {
			if len(r.Report.Issues) == 0 {
				fmt.Printf("PASS  %s\n", r.File)
				continue
			}
			for _, iss := range r.Report.Issues {
				fmt.Printf("%-8s %s [%s]: %s -> %s\n", strings.ToUpper(iss.Severity), r.File, iss.Code, iss.Message, iss.Suggestion)
			}
		}
	}

	if failed {
		return fmt.Errorf("SQL regression gate failed (%d issue(s) at or above severity %q)", totalIssues, *failOn)
	}
	return nil
}

func renderGateMarkdown(reports []gateFileReport, passed bool) string {
	var b strings.Builder
	icon := "✅ PASSED"
	if !passed {
		icon = "❌ FAILED"
	}
	fmt.Fprintf(&b, "### `cloudsql-edge` PR SQL Regression Gate: %s\n\n", icon)
	b.WriteString("| File | Severity | Rule | Finding & Remediation |\n")
	b.WriteString("| :--- | :---: | :--- | :--- |\n")
	anyIssue := false
	for _, r := range reports {
		for _, iss := range r.Report.Issues {
			anyIssue = true
			fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | %s — *%s* |\n",
				r.File, strings.ToUpper(iss.Severity), iss.Code, iss.Message, iss.Suggestion)
		}
	}
	if !anyIssue {
		fmt.Fprintf(&b, "| *(all %d files)* | PASS | — | No SQL safety or performance issues detected. |\n", len(reports))
	}
	return b.String()
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "error":
		return 3
	case "warn", "warning":
		return 2
	case "info":
		return 1
	default:
		return 3
	}
}

func splitSQLStatements(raw string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\'' {
			inSingle = !inSingle
		}
		if c == ';' && !inSingle {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}
