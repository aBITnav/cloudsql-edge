package finops

import (
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestFinOpsAttributionGroupingAndCSVExport(t *testing.T) {
	tr := NewTracker(config.FinOpsConfig{
		Enabled:            true,
		USDPerDBSecond:     0.001,
		USDPerMillionRows:  0.10,
		USDPer1KEmbeddings: 0.05,
	})
	tr.Record(UsageEvent{Tenant: "acme", Principal: "agent-a", WorkflowID: "wf-billing", DurationMS: 200, RowsScanned: 50000, EmbeddingCalls: 2})
	tr.Record(UsageEvent{Tenant: "acme", Principal: "agent-a", WorkflowID: "wf-billing", SemanticCacheHit: true})
	tr.Record(UsageEvent{Tenant: "globex", Principal: "agent-b", WorkflowID: "wf-support", DurationMS: 50, RowsScanned: 100})

	byTenant := tr.Report("tenant")
	if len(byTenant) != 2 || byTenant[0].Key != "acme" || byTenant[0].SemanticCacheHits != 1 || byTenant[0].EstimatedSavingsUSD <= 0 {
		t.Fatalf("unexpected tenant FinOps report: %+v", byTenant)
	}

	byWorkflow := tr.Report("workflow")
	if len(byWorkflow) != 2 || byWorkflow[0].Key != "wf-billing" {
		t.Fatalf("unexpected workflow FinOps report: %+v", byWorkflow)
	}

	csvOut := RenderCSV(byTenant)
	if !strings.Contains(csvOut, "group_by,key,queries") || !strings.Contains(csvOut, "tenant,acme,2") {
		t.Fatalf("unexpected FinOps CSV export:\n%s", csvOut)
	}
}
