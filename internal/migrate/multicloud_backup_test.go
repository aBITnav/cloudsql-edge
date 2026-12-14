package migrate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newInMemoryHTTPClient(h http.HandlerFunc) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Result(), nil
	})}
}

func TestAWSAndAzureBackupVerifiers(t *testing.T) {
	nowStr := time.Now().UTC().Add(-15 * time.Minute).Format(time.RFC3339)

	rdsClient := newInMemoryHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("Action") {
		case "DescribeDBInstances":
			_, _ = w.Write([]byte(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><BackupRetentionPeriod>7</BackupRetentionPeriod><LatestRestorableTime>` + nowStr + `</LatestRestorableTime></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`))
		case "DescribeDBSnapshots":
			_, _ = w.Write([]byte(`<DescribeDBSnapshotsResponse><DescribeDBSnapshotsResult><DBSnapshots><DBSnapshot><DBSnapshotIdentifier>rds-snap-1</DBSnapshotIdentifier><Status>available</Status><SnapshotCreateTime>` + nowStr + `</SnapshotCreateTime></DBSnapshot></DBSnapshots></DescribeDBSnapshotsResult></DescribeDBSnapshotsResponse>`))
		case "CreateDBSnapshot":
			_, _ = w.Write([]byte(`<CreateDBSnapshotResponse><CreateDBSnapshotResult><DBSnapshot><DBSnapshotIdentifier>rds-snap-manual</DBSnapshotIdentifier></DBSnapshot></CreateDBSnapshotResult></CreateDBSnapshotResponse>`))
		}
	})

	rdsV := &AWSRDSBackupVerifier{
		Region:           "us-east-1",
		DBIdentifier:     "prod-pg",
		Creds:            multicloud.AWSCredentials{AccessKeyID: "AKIA", SecretAccessKey: "SECRET"},
		EndpointOverride: "https://rds.mock.local",
		Client:           rdsClient,
	}
	st, err := rdsV.CheckBackup(context.Background(), "", "prod-pg")
	if err != nil || !st.BackupsEnabled || !st.PITREnabled || st.LastBackupID != "rds-snap-1" {
		t.Fatalf("AWS RDS backup verify failed: %+v err=%v", st, err)
	}
	snapID, err := rdsV.TriggerBackup(context.Background(), "", "prod-pg", "pre-migrate")
	if err != nil || snapID != "rds-snap-manual" {
		t.Fatalf("AWS RDS take backup failed: %q err=%v", snapID, err)
	}

	azClient := newInMemoryHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []map[string]any{
				{"name": "az-bkp-1", "properties": map[string]any{"backupType": "Full", "completedTime": nowStr}},
			},
		})
	})

	azV := &AzureFlexibleServerBackupVerifier{
		SubscriptionID:   "sub-1",
		ResourceGroup:    "rg-prod",
		ServerName:       "pg-prod",
		EndpointOverride: "https://management.azure.mock.local",
		Client:           azClient,
	}
	azSt, err := azV.CheckBackup(context.Background(), "", "pg-prod")
	if err != nil || !azSt.BackupsEnabled || azSt.LastBackupID != "az-bkp-1" {
		t.Fatalf("Azure backup verify failed: %+v err=%v", azSt, err)
	}
}
