// Package adk provides a zero-CLI, importable Google ADK Toolset for Go agents.
//
// Agents simply import "github.com/aBITnav/cloudsql-edge/pkg/adk" and "github.com/aBITnav/cloudsql-edge/pkg/edge"
// to embed multi-cloud SQL, Redis/KV, Document Store, ClickHouse OLAP, Agent Memory, and FinOps tools
// directly inside their Go process with zero sidecar or CLI binary.
package adk

import (
	"context"
	"fmt"
	"slices"

	"github.com/aBITnav/cloudsql-edge/pkg/edge"
)

// Tool represents a single ADK-compatible callable tool backed by an embedded edge.Gateway.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	exec        func(ctx context.Context, caller edge.Caller, args map[string]any) (ToolResult, error)
}

// Execute invokes the tool in-process with the caller's verified identity & tenant scope.
func (t Tool) Execute(ctx context.Context, caller edge.Caller, args map[string]any) (ToolResult, error) {
	return t.exec(ctx, caller, args)
}

// ToolResult wraps structured and compact-text outputs returned to the LLM / ADK runner.
type ToolResult struct {
	Text       string `json:"text"`
	Structured any    `json:"structured,omitempty"`
	IsError    bool   `json:"is_error,omitempty"`
}

// ToolsetOption customizes a Toolset.
type ToolsetOption func(*Toolset)

// WithAllowTools restricts the exposed tools to an explicit allowlist.
func WithAllowTools(names ...string) ToolsetOption {
	return func(ts *Toolset) {
		ts.allow = append(ts.allow, names...)
	}
}

// WithDefaultCaller sets a default caller identity when executing without per-call overrides.
func WithDefaultCaller(c edge.Caller) ToolsetOption {
	return func(ts *Toolset) {
		ts.defaultCaller = c
	}
}

// Toolset is a zero-CLI, embeddable ADK Toolset exposing all enabled cloudsql-edge capabilities in-process.
type Toolset struct {
	gw            *edge.Gateway
	allow         []string
	defaultCaller edge.Caller
}

// NewToolset creates a Go ADK Toolset directly backed by an in-process *edge.Gateway.
func NewToolset(gw *edge.Gateway, opts ...ToolsetOption) *Toolset {
	ts := &Toolset{
		gw:            gw,
		defaultCaller: edge.Caller{Subject: "adk-go-agent"},
	}
	for _, opt := range opts {
		opt(ts)
	}
	return ts
}

// Name returns the ADK Toolset identifier.
func (ts *Toolset) Name() string { return "cloudsql_edge_toolset" }

// Tools returns all enabled ADK tools (filtered by WithAllowTools when set).
func (ts *Toolset) Tools() []Tool {
	descs := ts.gw.ListToolsDirect()
	out := make([]Tool, 0, len(descs))
	for _, d := range descs {
		if len(ts.allow) > 0 && !slices.Contains(ts.allow, d.Name) {
			continue
		}
		toolName := d.Name
		out = append(out, Tool{
			Name:        toolName,
			Description: d.Description,
			InputSchema: d.InputSchema,
			Annotations: d.Annotations,
			exec: func(ctx context.Context, caller edge.Caller, args map[string]any) (ToolResult, error) {
				return ts.Invoke(ctx, caller, toolName, args)
			},
		})
	}
	return out
}

// Invoke calls any named tool directly in-process (zero HTTP / zero CLI subprocess).
func (ts *Toolset) Invoke(ctx context.Context, caller edge.Caller, toolName string, args map[string]any) (ToolResult, error) {
	if len(ts.allow) > 0 && !slices.Contains(ts.allow, toolName) {
		return ToolResult{IsError: true, Text: fmt.Sprintf("tool %q is not in allowlist", toolName)}, fmt.Errorf("tool %q not allowed", toolName)
	}
	if caller.Subject == "" && caller.TenantID == "" {
		caller = ts.defaultCaller
	}
	structured, text, isErr := ts.gw.CallToolDirect(ctx, caller, toolName, args)
	return ToolResult{
		Text:       text,
		Structured: structured,
		IsError:    isErr,
	}, nil
}

// GeminiFunctionDeclarations returns Gemini / Vertex AI / OpenAI function declarations for all enabled tools.
func (ts *Toolset) GeminiFunctionDeclarations() []map[string]any {
	tools := ts.Tools()
	decls := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		decls = append(decls, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"parameters":  t.InputSchema,
		})
	}
	return decls
}
