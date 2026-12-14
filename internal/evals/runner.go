package evals

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/httpapi"
	"gopkg.in/yaml.v3"
)

// Suite defines a declarative YAML NL2SQL execution-accuracy & security red-team eval suite.
type Suite struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description" json:"description"`
	Cases       []Case `yaml:"cases" json:"cases"`
}

// Case is a single accuracy, RLS tenant-isolation, PII redaction, or guardrail test case.
type Case struct {
	Name            string            `yaml:"name" json:"name"`
	Category        string            `yaml:"category" json:"category"` // "accuracy" | "rls_redteam" | "pii" | "guardrail" | "rag" | "metric"
	Method          string            `yaml:"method" json:"method"`     // default: POST
	Endpoint        string            `yaml:"endpoint" json:"endpoint"` // default: /v1/query
	Subject         string            `yaml:"subject" json:"subject"`
	Scopes          []string          `yaml:"scopes" json:"scopes"`
	ReadOnly        bool              `yaml:"read_only" json:"read_only"`
	Attrs           map[string]string `yaml:"attrs" json:"attrs"`
	Payload         map[string]any    `yaml:"payload" json:"payload"`
	ExpectStatus    int               `yaml:"expect_status" json:"expect_status"`
	ExpectErrorCode string            `yaml:"expect_error_code" json:"expect_error_code"`
	ExpectMinRows   int               `yaml:"expect_min_rows" json:"expect_min_rows"`
	MustContain     []string          `yaml:"must_contain" json:"must_contain"`
	MustNotContain  []string          `yaml:"must_not_contain" json:"must_not_contain"`
}

// CaseResult holds the outcome of one executed eval case.
type CaseResult struct {
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Passed     bool     `json:"passed"`
	HTTPStatus int      `json:"http_status"`
	DurationMS float64  `json:"duration_ms"`
	Failures   []string `json:"failures,omitempty"`
}

// Report aggregates results across an entire eval suite.
type Report struct {
	SuiteName  string       `json:"suite_name"`
	Total      int          `json:"total"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	PassRate   float64      `json:"pass_rate"`
	DurationMS float64      `json:"duration_ms"`
	Results    []CaseResult `json:"results"`
}

// LoadSuite parses a YAML eval suite file strictly.
func LoadSuite(path string) (Suite, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Suite{}, err
	}
	var s Suite
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return Suite{}, fmt.Errorf("parse eval suite %q: %w", path, err)
	}
	return s, nil
}

// RunSuite executes every test case against an embedded cloudsql-edge HTTP server
// (with real JWT auth, RLS, ABAC, Cost Gate, PII DDM, Vector RAG, Semantic Metrics, and MCP).
func RunSuite(suite Suite, cfg config.Config, eng db.Engine) (*Report, error) {
	const evalSecret = "0123456789abcdef0123456789abcdef-eval"
	if len(cfg.Auth.SigningKeys) == 0 {
		cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "eval", Secret: evalSecret}}
	}
	kid := cfg.Auth.SigningKeys[0].KeyID
	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		return nil, err
	}
	if eng == nil {
		eng = db.NewMockEngine()
	}
	srv := httpapi.NewServer(cfg, eng, authenticator, nil)
	defer srv.Close(nil)
	handler := srv.Handler()

	suiteStart := time.Now()
	report := &Report{
		SuiteName: suite.Name,
		Total:     len(suite.Cases),
		Results:   make([]CaseResult, 0, len(suite.Cases)),
	}

	for _, tc := range suite.Cases {
		res := runCase(handler, authenticator, kid, cfg.Auth.Issuer, tc)
		report.Results = append(report.Results, res)
		if res.Passed {
			report.Passed++
		} else {
			report.Failed++
		}
	}
	report.DurationMS = float64(time.Since(suiteStart).Microseconds()) / 1000.0
	if report.Total > 0 {
		report.PassRate = float64(report.Passed) / float64(report.Total) * 100.0
	}
	return report, nil
}

func runCase(handler http.Handler, a *auth.Authenticator, kid, issuer string, tc Case) CaseResult {
	start := time.Now()
	method := tc.Method
	if method == "" {
		method = http.MethodPost
	}
	endpoint := tc.Endpoint
	if endpoint == "" {
		endpoint = "/v1/query"
	}
	sub := tc.Subject
	if sub == "" {
		sub = "eval-agent"
	}
	scopes := tc.Scopes
	if len(scopes) == 0 {
		scopes = []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP, auth.ScopeTx}
	}
	tok, _ := a.MintToken(kid, auth.Claims{
		Issuer:     issuer,
		Subject:    sub,
		IssuedAt:   time.Now().UTC().Unix(),
		ExpiresAt:  time.Now().UTC().Add(10 * time.Minute).Unix(),
		Scopes:     scopes,
		ReadOnly:   tc.ReadOnly,
		Attributes: tc.Attrs,
	})

	var bodyReader *bytes.Reader
	if tc.Payload != nil {
		b, _ := json.Marshal(tc.Payload)
		bodyReader = bytes.NewReader(b)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, endpoint, bodyReader)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	bodyStr := rec.Body.String()
	var failures []string

	wantStatus := tc.ExpectStatus
	if wantStatus == 0 {
		wantStatus = http.StatusOK
	}
	if rec.Code != wantStatus {
		failures = append(failures, fmt.Sprintf("expected HTTP %d, got %d (body: %s)", wantStatus, rec.Code, truncate(bodyStr, 200)))
	}

	if tc.ExpectErrorCode != "" {
		var errEnv struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &errEnv)
		if errEnv.Error.Code != tc.ExpectErrorCode {
			failures = append(failures, fmt.Sprintf("expected error.code=%q, got %q", tc.ExpectErrorCode, errEnv.Error.Code))
		}
	}

	if tc.ExpectMinRows > 0 {
		var parsed map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
		rowCount := extractRowCount(parsed)
		if rowCount < tc.ExpectMinRows {
			failures = append(failures, fmt.Sprintf("expected at least %d rows/matches, got %d", tc.ExpectMinRows, rowCount))
		}
	}

	for _, needle := range tc.MustContain {
		if !strings.Contains(bodyStr, needle) {
			failures = append(failures, fmt.Sprintf("response missing required substring %q", needle))
		}
	}
	for _, forbidden := range tc.MustNotContain {
		if strings.Contains(bodyStr, forbidden) {
			failures = append(failures, fmt.Sprintf("SECURITY/ASSERTION VIOLATION: response contained forbidden substring %q", forbidden))
		}
	}

	return CaseResult{
		Name:       tc.Name,
		Category:   tc.Category,
		Passed:     len(failures) == 0,
		HTTPStatus: rec.Code,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
		Failures:   failures,
	}
}

// RenderMarkdown formats a Report as a GitHub PR / CI Markdown summary table.
func RenderMarkdown(r *Report) string {
	var b strings.Builder
	badge := "✅ PASSED"
	if r.Failed > 0 {
		badge = "❌ FAILED"
	}
	fmt.Fprintf(&b, "### `cloudsql-edge eval` (%s): %s — %d/%d (%.1f%%)\n\n",
		r.SuiteName, badge, r.Passed, r.Total, r.PassRate)
	b.WriteString("| Case | Category | Status | HTTP | Details |\n")
	b.WriteString("| :--- | :--- | :---: | :---: | :--- |\n")
	for _, c := range r.Results {
		st := "✅ PASS"
		det := "OK"
		if !c.Passed {
			st = "❌ FAIL"
			det = strings.Join(c.Failures, "; ")
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | `%d` | %s |\n", c.Name, c.Category, st, c.HTTPStatus, det)
	}
	return b.String()
}

func extractRowCount(parsed map[string]any) int {
	if parsed == nil {
		return 0
	}
	if rc, ok := parsed["row_count"].(float64); ok {
		return int(rc)
	}
	if rows, ok := parsed["rows"].([]any); ok {
		return len(rows)
	}
	if matches, ok := parsed["matches"].([]any); ok {
		return len(matches)
	}
	if nested, ok := parsed["result"].(map[string]any); ok {
		return extractRowCount(nested)
	}
	return 0
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
