package migrate

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
)

var (
	_ BackupVerifier = (*AWSRDSBackupVerifier)(nil)
	_ BackupVerifier = (*AzureFlexibleServerBackupVerifier)(nil)
)

// AWSRDSBackupVerifier implements BackupVerifier against public AWS RDS REST Query APIs
// (DescribeDBInstances, DescribeDBSnapshots, CreateDBSnapshot) signed with AWS SigV4.
type AWSRDSBackupVerifier struct {
	Region           string
	DBIdentifier     string
	Creds            multicloud.AWSCredentials
	EndpointOverride string
	Client           *http.Client
}

func (v *AWSRDSBackupVerifier) endpoint() string {
	if v.EndpointOverride != "" {
		return strings.TrimRight(v.EndpointOverride, "/")
	}
	region := v.Region
	if region == "" {
		region = "us-east-1"
	}
	return fmt.Sprintf("https://rds.%s.amazonaws.com", region)
}

func (v *AWSRDSBackupVerifier) httpClient() *http.Client {
	if v.Client != nil {
		return v.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (v *AWSRDSBackupVerifier) CheckBackup(ctx context.Context, _, instance string) (BackupStatus, error) {
	id := v.DBIdentifier
	if id == "" {
		id = instance
	}
	if id == "" {
		return BackupStatus{}, errors.New("aws_db_identifier is required for AWS RDS backup verification")
	}
	instBody, err := v.callRDS(ctx, url.Values{
		"Action":               {"DescribeDBInstances"},
		"Version":              {"2014-10-31"},
		"DBInstanceIdentifier": {id},
	})
	if err != nil {
		return BackupStatus{}, err
	}
	var instResp struct {
		Instances []struct {
			BackupRetentionPeriod int    `xml:"BackupRetentionPeriod"`
			LatestRestorableTime  string `xml:"LatestRestorableTime"`
		} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
	}
	if err := xml.Unmarshal(instBody, &instResp); err != nil {
		return BackupStatus{}, fmt.Errorf("parse AWS DescribeDBInstances XML: %w", err)
	}
	if len(instResp.Instances) == 0 {
		return BackupStatus{}, fmt.Errorf("AWS RDS instance %q not found", id)
	}
	inst := instResp.Instances[0]
	status := BackupStatus{
		BackupsEnabled: inst.BackupRetentionPeriod > 0,
		PITREnabled:    inst.BackupRetentionPeriod > 0 && inst.LatestRestorableTime != "",
	}
	if !status.BackupsEnabled {
		return status, nil
	}

	snapBody, err := v.callRDS(ctx, url.Values{
		"Action":               {"DescribeDBSnapshots"},
		"Version":              {"2014-10-31"},
		"DBInstanceIdentifier": {id},
	})
	if err != nil {
		return status, err
	}
	var snapResp struct {
		Snapshots []struct {
			ID         string `xml:"DBSnapshotIdentifier"`
			Status     string `xml:"Status"`
			CreateTime string `xml:"SnapshotCreateTime"`
		} `xml:"DescribeDBSnapshotsResult>DBSnapshots>DBSnapshot"`
	}
	if err := xml.Unmarshal(snapBody, &snapResp); err != nil {
		return status, fmt.Errorf("parse AWS DescribeDBSnapshots XML: %w", err)
	}
	var latest time.Time
	for _, s := range snapResp.Snapshots {
		if strings.EqualFold(s.Status, "available") {
			if ts, parseErr := time.Parse(time.RFC3339, s.CreateTime); parseErr == nil && ts.After(latest) {
				latest = ts
				status.LastBackupID = s.ID
				status.LastBackupTime = ts
			}
		}
	}
	return status, nil
}

func (v *AWSRDSBackupVerifier) TriggerBackup(ctx context.Context, _, instance, _ string) (string, error) {
	id := v.DBIdentifier
	if id == "" {
		id = instance
	}
	snapID := fmt.Sprintf("cloudsql-edge-%d", time.Now().UTC().Unix())
	body, err := v.callRDS(ctx, url.Values{
		"Action":               {"CreateDBSnapshot"},
		"Version":              {"2014-10-31"},
		"DBInstanceIdentifier": {id},
		"DBSnapshotIdentifier": {snapID},
	})
	if err != nil {
		return "", err
	}
	var res struct {
		ID string `xml:"CreateDBSnapshotResult>DBSnapshot>DBSnapshotIdentifier"`
	}
	if err := xml.Unmarshal(body, &res); err == nil && res.ID != "" {
		return res.ID, nil
	}
	return snapID, nil
}

func (v *AWSRDSBackupVerifier) callRDS(ctx context.Context, form url.Values) ([]byte, error) {
	payload := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint()+"/", strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	region := v.Region
	if region == "" {
		region = "us-east-1"
	}
	multicloud.SignAWSRequest(req, payload, "rds", region, v.Creds, time.Now().UTC())
	resp, err := v.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("aws rds request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("aws rds HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// AzureFlexibleServerBackupVerifier implements BackupVerifier via public Azure ARM REST APIs
// for Azure Database for PostgreSQL / MySQL Flexible Server.
type AzureFlexibleServerBackupVerifier struct {
	SubscriptionID   string
	ResourceGroup    string
	ServerName       string
	EngineProvider   string // "Microsoft.DBforPostgreSQL" (default) or "Microsoft.DBforMySQL"
	TokenProvider    *multicloud.AzureEntraTokenProvider
	EndpointOverride string
	Client           *http.Client
}

func (v *AzureFlexibleServerBackupVerifier) CheckBackup(ctx context.Context, _, instance string) (BackupStatus, error) {
	srvName := v.ServerName
	if srvName == "" {
		srvName = instance
	}
	if v.SubscriptionID == "" || v.ResourceGroup == "" || srvName == "" {
		return BackupStatus{}, errors.New("azure subscription_id, resource_group, and server_name are required")
	}
	provider := v.EngineProvider
	if provider == "" {
		provider = "Microsoft.DBforPostgreSQL"
	}
	base := strings.TrimRight(v.EndpointOverride, "/")
	if base == "" {
		base = "https://management.azure.com"
	}
	u := fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s/providers/%s/flexibleServers/%s/backups?api-version=2023-06-01-preview",
		base, url.PathEscape(v.SubscriptionID), url.PathEscape(v.ResourceGroup), provider, url.PathEscape(srvName))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return BackupStatus{}, err
	}
	if v.TokenProvider != nil {
		tok, err := v.TokenProvider.Token(ctx)
		if err != nil {
			return BackupStatus{}, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return BackupStatus{}, fmt.Errorf("azure backups request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return BackupStatus{}, fmt.Errorf("azure backups HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Value []struct {
			Name       string `json:"name"`
			Properties struct {
				BackupType    string `json:"backupType"`
				CompletedTime string `json:"completedTime"`
			} `json:"properties"`
		} `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return BackupStatus{}, err
	}
	status := BackupStatus{BackupsEnabled: len(payload.Value) > 0, PITREnabled: len(payload.Value) > 0}
	for _, b := range payload.Value {
		if ts, parseErr := time.Parse(time.RFC3339, b.Properties.CompletedTime); parseErr == nil && ts.After(status.LastBackupTime) {
			status.LastBackupID = b.Name
			status.LastBackupTime = ts
		}
	}
	return status, nil
}

func (v *AzureFlexibleServerBackupVerifier) TriggerBackup(_ context.Context, _, _, _ string) (string, error) {
	return "", errors.New("Azure Flexible Server on-demand backup requires Azure ARM/CLI backup PUT")
}
