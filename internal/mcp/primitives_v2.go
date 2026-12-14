package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
)

type promptDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Arguments   []promptArgument `json:"arguments,omitempty"`
}

type promptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

func (s *Server) listResources() []map[string]any {
	resources := []map[string]any{
		{
			"uri":         "cloudsql://schema/overview",
			"name":        "Cloud SQL Schema Overview",
			"description": "Tables, views, and estimated row counts in the connected Cloud SQL database",
			"mimeType":    "application/json",
		},
		{
			"uri":         "cloudsql://advisors/health",
			"name":        "Cloud SQL Security & Performance Advisors",
			"description": "Live actionable findings (missing PKs, unindexed FKs, missing RLS, dead-tuple bloat)",
			"mimeType":    "application/json",
		},
		{
			"uri":         "cloudsql://plans/regressions",
			"name":        "EXPLAIN Query Plan Regressions",
			"description": "Detected SQL fingerprint plan regressions (Index Scan -> Seq Scan or cost spikes)",
			"mimeType":    "application/json",
		},
	}
	if s.metricsCat != nil {
		resources = append(resources, map[string]any{
			"uri":         "cloudsql://metrics/catalog",
			"name":        "Verified Semantic KPI Catalog",
			"description": "Pre-approved business KPIs with dimensions, grains, and parameter contracts",
			"mimeType":    "application/json",
		})
	}
	return resources
}

func (s *Server) listResourceTemplates() []map[string]any {
	return []map[string]any{
		{
			"uriTemplate": "cloudsql://schema/{table}",
			"name":        "Table Schema & Columns",
			"description": "Describe columns, types, and primary keys for a specific Cloud SQL table",
			"mimeType":    "application/json",
		},
		{
			"uriTemplate": "cloudsql://metrics/{name}",
			"name":        "Semantic KPI Specification",
			"description": "Inspect metadata and public parameters for a single verified business metric",
			"mimeType":    "application/json",
		},
	}
}

func (s *Server) readResource(ctx context.Context, uri string) (map[string]any, *rpcError) {
	switch {
	case uri == "cloudsql://schema/overview":
		tables, err := s.engine.SchemaOverview(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		raw, _ := json.MarshalIndent(tables, "", "  ")
		return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil

	case strings.HasPrefix(uri, "cloudsql://schema/"):
		table := strings.TrimSpace(strings.TrimPrefix(uri, "cloudsql://schema/"))
		cols, err := s.engine.DescribeTable(ctx, "", table)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		raw, _ := json.MarshalIndent(map[string]any{"table": table, "columns": cols}, "", "  ")
		return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil

	case uri == "cloudsql://advisors/health":
		findings, err := s.engine.HealthAdvisors(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		raw, _ := json.MarshalIndent(findings, "", "  ")
		return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil

	case uri == "cloudsql://plans/regressions":
		var regs any = []any{}
		if s.planMonitor != nil {
			regs = s.planMonitor.Regressions()
		}
		raw, _ := json.MarshalIndent(map[string]any{"regressions": regs}, "", "  ")
		return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil

	case uri == "cloudsql://metrics/catalog":
		var list any = []any{}
		if s.metricsCat != nil {
			list = s.metricsCat.List()
		}
		raw, _ := json.MarshalIndent(map[string]any{"metrics": list}, "", "  ")
		return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil

	case strings.HasPrefix(uri, "cloudsql://metrics/"):
		name := strings.TrimSpace(strings.TrimPrefix(uri, "cloudsql://metrics/"))
		if s.metricsCat != nil {
			for _, m := range s.metricsCat.List() {
				if m["name"] == name {
					raw, _ := json.MarshalIndent(m, "", "  ")
					return map[string]any{"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": string(raw)}}}, nil
				}
			}
		}
		return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("semantic metric resource %q not found", name)}

	default:
		return nil, &rpcError{
			Code:    -32602,
			Message: "unknown resource URI; supported: cloudsql://schema/overview, cloudsql://schema/{table}, cloudsql://metrics/catalog, cloudsql://metrics/{name}, cloudsql://advisors/health, cloudsql://plans/regressions",
		}
	}
}

func (s *Server) listPrompts() []promptDefinition {
	return []promptDefinition{
		{
			Name:        "diagnose_slow_queries",
			Description: "Inspect Cloud SQL slow query digests, health advisors, and EXPLAIN plan regressions to recommend targeted indexes.",
			Arguments: []promptArgument{
				{Name: "limit", Description: "Number of slow query digests to inspect (default: 10)", Required: false},
			},
		},
		{
			Name:        "safe_migration_review",
			Description: "Review a proposed DDL/DML migration using cloudsql_lint_sql, EXPLAIN plan checks, and PITR sandbox verification.",
			Arguments: []promptArgument{
				{Name: "sql", Description: "SQL migration statement(s) to review", Required: true},
			},
		},
		{
			Name:        "tenant_kpi_report",
			Description: "Generate an executive report strictly from verified Semantic Layer metrics without writing ad-hoc SQL.",
			Arguments: []promptArgument{
				{Name: "metric", Description: "Optional specific metric name to focus on", Required: false},
			},
		},
		{
			Name:        "pii_exposure_audit",
			Description: "Audit schema columns, RLS policies, and recent audit log redactions for potential PII exposure.",
			Arguments: []promptArgument{
				{Name: "table", Description: "Optional table name to inspect", Required: false},
			},
		},
	}
}

func (s *Server) getPrompt(name string, args map[string]string) (map[string]any, *rpcError) {
	switch name {
	case "diagnose_slow_queries":
		limit := args["limit"]
		if limit == "" {
			limit = "10"
		}
		return map[string]any{
			"description": "Cloud SQL slow-query & plan-regression diagnosis workflow",
			"messages": []map[string]any{
				{
					"role": "user",
					"content": map[string]any{
						"type": "text",
						"text": fmt.Sprintf(
							"Diagnose Cloud SQL performance bottlenecks:\n1. Call `cloudsql_slow_queries` (limit=%s) and `cloudsql_health_advisors`.\n2. Read resource `cloudsql://plans/regressions` for recent EXPLAIN drift.\n3. Run `cloudsql_explain_query` on the top bottleneck SQL.\n4. Output prioritized CREATE INDEX CONCURRENTLY or query rewrite recommendations with estimated impact.",
							limit,
						),
					},
				},
			},
		}, nil

	case "safe_migration_review":
		sqlText := strings.TrimSpace(args["sql"])
		if sqlText == "" {
			return nil, &rpcError{Code: -32602, Message: "prompt 'safe_migration_review' requires argument 'sql'"}
		}
		return map[string]any{
			"description": "Zero-downtime Cloud SQL migration safety review",
			"messages": []map[string]any{
				{
					"role": "user",
					"content": map[string]any{
						"type": "text",
						"text": fmt.Sprintf(
							"Review this Cloud SQL migration safely before production rollout:\n```sql\n%s\n```\nSteps:\n1. Call `cloudsql_lint_sql` to check lock hazards and unfiltered writes.\n2. Call `cloudsql_search_schema` for referenced tables and FK dependents.\n3. If DML, test with `cloudsql_dry_run_mutation` or spin up an ephemeral PITR clone via `cloudsql_create_sandbox`.\n4. Return a Go/No-Go checklist with rollback SQL.",
							sqlText,
						),
					},
				},
			},
		}, nil

	case "tenant_kpi_report":
		metric := strings.TrimSpace(args["metric"])
		focus := "all verified metrics in resource `cloudsql://metrics/catalog`"
		if metric != "" {
			focus = fmt.Sprintf("verified metric `%s`", metric)
		}
		return map[string]any{
			"description": "Governed Semantic Layer KPI report",
			"messages": []map[string]any{
				{
					"role": "user",
					"content": map[string]any{
						"type": "text",
						"text": fmt.Sprintf(
							"Build a grounded KPI summary using ONLY %s via `cloudsql_query_metric`. Do not invent ad-hoc revenue or user SQL. Cite each metric name and exact returned numbers.",
							focus,
						),
					},
				},
			},
		}, nil

	case "pii_exposure_audit":
		target := strings.TrimSpace(args["table"])
		scope := "all tables in `cloudsql://schema/overview`"
		if target != "" {
			scope = fmt.Sprintf("table `cloudsql://schema/%s`", target)
		}
		return map[string]any{
			"description": "PII governance & RLS audit workflow",
			"messages": []map[string]any{
				{
					"role": "user",
					"content": map[string]any{
						"type": "text",
						"text": fmt.Sprintf(
							"Audit PII governance for %s:\n1. Inspect columns for sensitive identifiers (email, ssn, phone, token, secret, card).\n2. Check `cloudsql_health_advisors` for tables missing RLS policies.\n3. Inspect `cloudsql_audit_log` for blocked or redacted queries.\n4. Recommend conditional `guardrails.pii.columns` DDM rules.",
							scope,
						),
					},
				},
			},
		}, nil

	default:
		return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("unknown prompt %q", name)}
	}
}

func (s *Server) handleTaskRPC(principal auth.Principal, req rpcRequest) rpcResponse {
	isAdmin := principal.HasScope(auth.ScopeAdmin)
	switch req.Method {
	case "tasks/create":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "tasks/create requires tool 'name' and optional 'arguments'"}}
		}
		task := s.tasks.Submit(principal.Subject, p.Name, func(taskCtx context.Context) toolCallResult {
			res := s.callTool(taskCtx, principal, toolCallParams{Name: p.Name, Arguments: p.Arguments})
			s.metrics.ObserveMCP(p.Name, !res.IsError)
			return res
		})
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: task}

	case "tasks/get":
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.TaskID) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "tasks/get requires 'task_id'"}}
		}
		task, err := s.tasks.Get(p.TaskID, principal.Subject, isAdmin)
		if err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: err.Error()}}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: task}

	case "tasks/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tasks": s.tasks.List(principal.Subject, isAdmin)}}

	case "tasks/cancel":
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.TaskID) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "tasks/cancel requires 'task_id'"}}
		}
		task, err := s.tasks.Cancel(p.TaskID, principal.Subject, isAdmin)
		if err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: err.Error()}}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: task}

	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "unknown tasks method"}}
	}
}
