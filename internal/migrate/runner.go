package migrate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
	sqladmin "google.golang.org/api/sqladmin/v1"
)

var (
	ErrBackupVerificationFailed = errors.New("pre-migration Cloud SQL backup verification failed")
	ErrMigrationLockHazard      = errors.New("migration blocked due to lock hazard or unsafe SQL")
)

// BackupStatus summarizes the verified Data Protection posture of a Cloud SQL instance.
type BackupStatus struct {
	BackupsEnabled bool      `json:"backups_enabled"`
	PITREnabled    bool      `json:"pitr_enabled"`
	LastBackupTime time.Time `json:"last_backup_time,omitempty"`
	LastBackupID   string    `json:"last_backup_id,omitempty"`
	TriggeredNew   bool      `json:"triggered_new,omitempty"`
}

// BackupVerifier abstracts public Cloud SQL Admin API v1 backup inspection & on-demand snapshots.
type BackupVerifier interface {
	CheckBackup(ctx context.Context, project, instance string) (BackupStatus, error)
	TriggerBackup(ctx context.Context, project, instance, description string) (string, error)
}

// CloudSQLAdminBackupVerifier uses the official public google.golang.org/api/sqladmin/v1 client.
type CloudSQLAdminBackupVerifier struct{}

func (CloudSQLAdminBackupVerifier) CheckBackup(ctx context.Context, project, instance string) (BackupStatus, error) {
	svc, err := sqladmin.NewService(ctx)
	if err != nil {
		return BackupStatus{}, fmt.Errorf("init sqladmin client: %w", err)
	}
	inst, err := svc.Instances.Get(project, instance).Context(ctx).Do()
	if err != nil {
		return BackupStatus{}, fmt.Errorf("get instance %s/%s: %w", project, instance, err)
	}
	st := BackupStatus{}
	if inst.Settings != nil && inst.Settings.BackupConfiguration != nil {
		bc := inst.Settings.BackupConfiguration
		st.BackupsEnabled = bc.Enabled
		st.PITREnabled = bc.PointInTimeRecoveryEnabled || bc.BinaryLogEnabled
	}
	runs, err := svc.BackupRuns.List(project, instance).MaxResults(10).Context(ctx).Do()
	if err != nil {
		return st, fmt.Errorf("list backup runs: %w", err)
	}
	for _, r := range runs.Items {
		if strings.EqualFold(r.Status, "SUCCESSFUL") {
			if ts, err := time.Parse(time.RFC3339, r.EndTime); err == nil {
				if ts.After(st.LastBackupTime) {
					st.LastBackupTime = ts
					st.LastBackupID = fmt.Sprintf("%d", r.Id)
				}
			}
		}
	}
	return st, nil
}

func (CloudSQLAdminBackupVerifier) TriggerBackup(ctx context.Context, project, instance, description string) (string, error) {
	svc, err := sqladmin.NewService(ctx)
	if err != nil {
		return "", err
	}
	op, err := svc.BackupRuns.Insert(project, instance, &sqladmin.BackupRun{
		Description: description,
	}).Context(ctx).Do()
	if err != nil {
		return "", err
	}
	return op.Name, nil
}

// MockBackupVerifier simulates Cloud SQL Data Protection backup status offline for tests & dev.
type MockBackupVerifier struct {
	Status           BackupStatus
	TriggeredBackups []string
}

func (m *MockBackupVerifier) CheckBackup(_ context.Context, _, _ string) (BackupStatus, error) {
	return m.Status, nil
}

func (m *MockBackupVerifier) TriggerBackup(_ context.Context, _, _, desc string) (string, error) {
	id := fmt.Sprintf("mock-backup-%d", len(m.TriggeredBackups)+1)
	m.TriggeredBackups = append(m.TriggeredBackups, desc)
	m.Status.BackupsEnabled = true
	m.Status.LastBackupTime = time.Now().UTC()
	m.Status.LastBackupID = id
	return id, nil
}

// RunRequest describes a backup-verified, lock-timeout-bounded online migration run.
type RunRequest struct {
	Statements    []string `json:"statements"`
	VerifyBackup  bool     `json:"verify_backup"`
	TakeBackup    bool     `json:"take_backup"`
	DryRun        bool     `json:"dry_run"`
	AllowWarnings bool     `json:"allow_warnings"`
	LockTimeoutMS int      `json:"lock_timeout_ms,omitempty"`
}

// RunResult reports backup status, lock-hazard linting, and execution outcome.
type RunResult struct {
	Backup           BackupStatus           `json:"backup"`
	LintIssues       []guardrails.LintIssue `json:"lint_issues,omitempty"`
	StatementsRun    int                    `json:"statements_run"`
	DryRun           bool                   `json:"dry_run"`
	LockTimeoutApplied string               `json:"lock_timeout_applied"`
	DurationMS       float64                `json:"duration_ms"`
}

var (
	reCreateIndexNoConcurrent = regexp.MustCompile(`(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+`)
	reConcurrently            = regexp.MustCompile(`(?i)\bCONCURRENTLY\b`)
	reAddColumnNotNull        = regexp.MustCompile(`(?i)\bALTER\s+TABLE\b.*\bADD\s+COLUMN\b.*\bNOT\s+NULL\b`)
	reHasDefault              = regexp.MustCompile(`(?i)\bDEFAULT\b`)
)

// Runner orchestrates safe, backup-verified, lock-timeout-guarded online schema migrations.
type Runner struct {
	cfg      config.MigrationsConfig
	verifier BackupVerifier
}

// NewRunner constructs a migration Runner.
func NewRunner(cfg config.MigrationsConfig, verifier BackupVerifier) *Runner {
	if cfg.MaxBackupAge <= 0 {
		cfg.MaxBackupAge = 24 * time.Hour
	}
	if cfg.LockTimeout <= 0 {
		cfg.LockTimeout = 3 * time.Second
	}
	if cfg.StmtTimeout <= 0 {
		cfg.StmtTimeout = 30 * time.Second
	}
	if verifier == nil {
		if cfg.MockBackupMode {
			verifier = &MockBackupVerifier{
				Status: BackupStatus{
					BackupsEnabled: true,
					PITREnabled:    true,
					LastBackupTime: time.Now().UTC().Add(-15 * time.Minute),
					LastBackupID:   "mock-bkp-latest",
				},
			}
		} else {
			switch cfg.Provider {
			case config.ProviderAWS:
				creds, _ := multicloud.ResolveAWSCredentials(context.Background(), multicloud.AWSCredentials{}, nil)
				verifier = &AWSRDSBackupVerifier{
					Region:       cfg.AWSRegion,
					DBIdentifier: cfg.AWSDBIdentifier,
					Creds:        creds,
				}
			case config.ProviderAzure:
				verifier = &AzureFlexibleServerBackupVerifier{
					SubscriptionID: cfg.AzureSubscriptionID,
					ResourceGroup:  cfg.AzureResourceGroup,
					ServerName:     cfg.AzureServerName,
					TokenProvider:  multicloud.NewAzureEntraTokenProvider(multicloud.AzureEntraConfig{Resource: multicloud.AzureARMResource}, nil),
				}
			default:
				verifier = CloudSQLAdminBackupVerifier{}
			}
		}
	}
	return &Runner{cfg: cfg, verifier: verifier}
}

// Run executes backup verification, DDL lock-hazard linting, and bounded-lock-timeout execution.
func (r *Runner) Run(ctx context.Context, eng db.Engine, req RunRequest) (*RunResult, error) {
	start := time.Now()
	if len(req.Statements) == 0 {
		return nil, errors.New("at least one migration statement is required")
	}

	lockTimeout := r.cfg.LockTimeout
	if req.LockTimeoutMS > 0 {
		lockTimeout = time.Duration(req.LockTimeoutMS) * time.Millisecond
	}
	res := &RunResult{
		DryRun:             req.DryRun,
		LockTimeoutApplied: lockTimeout.String(),
	}

	// 1. Pre-migration Cloud SQL Backup & PITR Verification
	if req.VerifyBackup || req.TakeBackup {
		st, err := r.verifier.CheckBackup(ctx, r.cfg.Project, r.cfg.Instance)
		if err != nil {
			return res, fmt.Errorf("%w: %v", ErrBackupVerificationFailed, err)
		}
		if req.TakeBackup {
			id, err := r.verifier.TriggerBackup(ctx, r.cfg.Project, r.cfg.Instance, "cloudsql-edge pre-migration snapshot")
			if err != nil {
				return res, fmt.Errorf("%w: trigger on-demand backup: %v", ErrBackupVerificationFailed, err)
			}
			st.TriggeredNew = true
			st.LastBackupID = id
			st.LastBackupTime = time.Now().UTC()
		}
		res.Backup = st
		if !st.BackupsEnabled {
			return res, fmt.Errorf("%w: automated backups are disabled on %s/%s", ErrBackupVerificationFailed, r.cfg.Project, r.cfg.Instance)
		}
		if r.cfg.RequirePITR && !st.PITREnabled {
			return res, fmt.Errorf("%w: Point-in-Time Recovery (PITR) is disabled on %s/%s", ErrBackupVerificationFailed, r.cfg.Project, r.cfg.Instance)
		}
		if st.LastBackupTime.IsZero() || time.Since(st.LastBackupTime) > r.cfg.MaxBackupAge {
			return res, fmt.Errorf("%w: no successful backup within %s (last=%v); pass take_backup=true first", ErrBackupVerificationFailed, r.cfg.MaxBackupAge, st.LastBackupTime)
		}
	}

	// 2. DDL Lock-Hazard & SQL Safety Lint
	for _, stmt := range req.Statements {
		rep := guardrails.LintSQL(stmt, eng.Dialect())
		res.LintIssues = append(res.LintIssues, rep.Issues...)
		if eng.Dialect() == config.EnginePostgres || eng.Dialect() == config.EngineMock {
			if reCreateIndexNoConcurrent.MatchString(stmt) && !reConcurrently.MatchString(stmt) {
				res.LintIssues = append(res.LintIssues, guardrails.LintIssue{
					Code:       "LOCK_HAZARD_NON_CONCURRENT_INDEX",
					Severity:   "critical",
					Message:    "CREATE INDEX without CONCURRENTLY acquires a SHARE lock blocking table writes.",
					Suggestion: "Use CREATE INDEX CONCURRENTLY instead.",
				})
			}
			if reAddColumnNotNull.MatchString(stmt) && !reHasDefault.MatchString(stmt) {
				res.LintIssues = append(res.LintIssues, guardrails.LintIssue{
					Code:       "LOCK_HAZARD_NOT_NULL_NO_DEFAULT",
					Severity:   "error",
					Message:    "ADD COLUMN ... NOT NULL without DEFAULT fails on populated tables or forces a full table rewrite.",
					Suggestion: "Add the column nullable or with a DEFAULT, backfill, then add NOT VALID CHECK constraint.",
				})
			}
		}
	}

	for _, iss := range res.LintIssues {
		if iss.Severity == "critical" || (iss.Severity == "error" && !req.AllowWarnings) {
			return res, fmt.Errorf("%w: [%s] %s", ErrMigrationLockHazard, iss.Code, iss.Message)
		}
	}

	// 3. Execute statements with safe lock_timeout & statement_timeout session vars (or dry-run preview)
	if !req.DryRun {
		sessVars := map[string]string{
			"lock_timeout":      fmt.Sprintf("%dms", lockTimeout.Milliseconds()),
			"statement_timeout": fmt.Sprintf("%dms", r.cfg.StmtTimeout.Milliseconds()),
		}
		for _, stmt := range req.Statements {
			if _, err := eng.Query(ctx, stmt, nil, db.QueryOptions{
				MaxRows:     10,
				RowFormat:   db.RowFormatObject,
				Target:      db.TargetPrimary,
				SessionVars: sessVars,
			}); err != nil {
				return res, fmt.Errorf("execute migration statement: %w", err)
			}
			res.StatementsRun++
		}
	}

	res.DurationMS = float64(time.Since(start).Microseconds()) / 1000.0
	return res, nil
}
