package approvals

import (
	"fmt"
	"strings"
)

// BuildSlackCard renders a Slack Block Kit interactive approval card for a pending mutation proposal.
func BuildSlackCard(p *Proposal, callbackURL string) map[string]any {
	affected := int64(0)
	if p.DryRunPreview != nil {
		affected = p.DryRunPreview.RowsAffected
	}
	return map[string]any{
		"text": fmt.Sprintf("Cloud SQL Approval Required: %s (%s)", p.ToolName, p.ID),
		"blocks": []map[string]any{
			{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": "Cloud SQL Edge — Human Approval Required"},
			},
			{
				"type": "section",
				"fields": []map[string]any{
					{"type": "mrkdwn", "text": fmt.Sprintf("*Proposal ID:*\n`%s`", p.ID)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Tool:*\n`%s`", p.ToolName)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Proposed By:*\n`%s`", p.RequestedBy)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Dry-Run Affected Rows:*\n`%d`", affected)},
				},
			},
			{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*SQL Statement:*\n```sql\n%s\n```", p.SQL)},
			},
			{
				"type": "actions",
				"elements": []map[string]any{
					{
						"type":      "button",
						"style":     "primary",
						"action_id": "cloudsql_edge_approve",
						"text":      map[string]any{"type": "plain_text", "text": "Approve & Commit"},
						"value":     fmt.Sprintf("%s|%s|approve|%s", p.ID, p.ApprovalToken, callbackURL),
					},
					{
						"type":      "button",
						"style":     "danger",
						"action_id": "cloudsql_edge_reject",
						"text":      map[string]any{"type": "plain_text", "text": "Reject"},
						"value":     fmt.Sprintf("%s|%s|reject|%s", p.ID, p.ApprovalToken, callbackURL),
					},
				},
			},
		},
	}
}

// BuildGitHubComment renders a Markdown PR / Issue comment summarizing a pending mutation proposal.
func BuildGitHubComment(p *Proposal, approveEndpoint string) string {
	affected := int64(0)
	if p.DryRunPreview != nil {
		affected = p.DryRunPreview.RowsAffected
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### 🔐 `cloudsql-edge` Mutation Approval Required (`%s`)\n\n", p.ID)
	fmt.Fprintf(&b, "- **Tool:** `%s`\n- **Proposed By:** `%s`\n- **Dry-Run Rows Affected:** `%d`\n- **Revertable:** `%v`\n\n",
		p.ToolName, p.RequestedBy, affected, strings.TrimSpace(p.RevertSQL) != "")
	fmt.Fprintf(&b, "```sql\n%s\n```\n\n", p.SQL)
	if approveEndpoint != "" {
		fmt.Fprintf(&b, "Approve via `POST %s/v1/approvals/%s/approve` with signed `approval_token`.\n",
			strings.TrimRight(approveEndpoint, "/"), p.ID)
	}
	return b.String()
}

// BuildMCPElicitation produces an MCP 2026 `elicitation/create` consent schema for inline human-in-the-loop approval.
func BuildMCPElicitation(p *Proposal) map[string]any {
	affected := int64(0)
	if p.DryRunPreview != nil {
		affected = p.DryRunPreview.RowsAffected
	}
	return map[string]any{
		"method": "elicitation/create",
		"params": map[string]any{
			"message": fmt.Sprintf(
				"Approve Cloud SQL write proposal %s (%s) affecting %d row(s) in dry-run?\nSQL: %s",
				p.ID, p.ToolName, affected, p.SQL,
			),
			"requestedSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"decision": map[string]any{
						"type":        "string",
						"enum":        []string{"approve", "reject"},
						"description": "Whether to commit or reject this dry-run verified mutation",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Optional audit note recorded in the immutable audit log",
					},
				},
				"required": []string{"decision"},
			},
			"proposal_id":    p.ID,
			"approval_token": p.ApprovalToken,
		},
	}
}
