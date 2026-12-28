package models

import "time"

// ScanCredential represents an encrypted credential for read-only agentless scanning.
type ScanCredential struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Protocol      string    `json:"protocol"` // ssh | winrm | snmpv3
	Username      string    `json:"username"`
	Port          int       `json:"port"`
	HostKeyFP     string    `json:"host_key_fp,omitempty"`
	TOFUEnabled   bool      `json:"tofu_enabled"`
	HasSecret     bool      `json:"has_secret"`
	HasPrivateKey bool      `json:"has_private_key"`
	CreatedBy     string    `json:"created_by,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ScanTarget defines a CIDR/host scope for read-only agentless vulnerability discovery.
type ScanTarget struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Targets        []string   `json:"targets"`
	Protocol       string     `json:"protocol"`
	Port           int        `json:"port"`
	CredentialID   string     `json:"credential_id,omitempty"`
	CredentialName string     `json:"credential_name,omitempty"`
	ScheduleCron   string     `json:"schedule_cron,omitempty"`
	Enabled        bool       `json:"enabled"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastStatus     string     `json:"last_status"`
	CreatedAt      time.Time  `json:"created_at"`
}

// ScanRun records an execution of an agentless scan target.
type ScanRun struct {
	ID              string     `json:"id"`
	TargetID        string     `json:"target_id"`
	TargetName      string     `json:"target_name,omitempty"`
	Status          string     `json:"status"` // running | completed | failed | partial
	HostsScanned    int        `json:"hosts_scanned"`
	ItemsIngested   int        `json:"items_ingested"`
	FindingsMatched int        `json:"findings_matched"`
	ErrorSummary    string     `json:"error_summary,omitempty"`
	LogLines        []string   `json:"log_lines"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

// PostureCheckResult represents one typed read-only compliance check on an asset.
type PostureCheckResult struct {
	CheckID     string     `json:"check_id"`
	Title       string     `json:"title"`
	Category    string     `json:"category"`
	AssetID     string     `json:"asset_id"`
	Hostname    string     `json:"hostname"`
	Status      string     `json:"status"` // pass | fail | unknown | excepted
	Detail      string     `json:"detail"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
	ExceptedTil *time.Time `json:"excepted_until,omitempty"`
}

// PolicyException represents an expiring compliance exception (requester != approver).
type PolicyException struct {
	ID          string    `json:"id"`
	AssetID     string    `json:"asset_id"`
	Hostname    string    `json:"hostname,omitempty"`
	CheckID     string    `json:"check_id"`
	Reason      string    `json:"reason"`
	RequestedBy string    `json:"requested_by"`
	ApprovedBy  string    `json:"approved_by"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// HostLabel is a dynamic auto-membership rule grouping endpoints.
type HostLabel struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Color       string    `json:"color"`
	Description string    `json:"description"`
	RuleField   string    `json:"rule_field"` // os_family | distro | env | internet_exposed | critical_findings
	RuleOp      string    `json:"rule_op"`    // eq | contains | gt
	RuleValue   string    `json:"rule_value"`
	MemberCount int       `json:"member_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// RepositorySummary aggregates package repositories / sources observed across the fleet.
type RepositorySummary struct {
	Ecosystem  string   `json:"ecosystem"`
	Source     string   `json:"source"`
	HostCount  int      `json:"host_count"`
	Hosts      []string `json:"hosts"`
	ItemCount  int      `json:"item_count"`
	HealthNote string   `json:"health_note"`
}

// PatchCampaign represents a declarative OS/package patch rollout (Dry-Run -> Approve -> Canary -> Apply).
type PatchCampaign struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Mode         string              `json:"mode"`   // dry_run | apply
	Status       string              `json:"status"` // draft | pending_approval | approved | running | completed | aborted | rolled_back
	RingStrategy string              `json:"ring_strategy"`
	OnlyWithCVEs bool                `json:"only_with_cves"`
	CreatedBy    string              `json:"created_by"`
	ApprovedBy   string              `json:"approved_by,omitempty"`
	ApprovedAt   *time.Time          `json:"approved_at,omitempty"`
	StartedAt    *time.Time          `json:"started_at,omitempty"`
	FinishedAt   *time.Time          `json:"finished_at,omitempty"`
	Summary      string              `json:"summary"`
	TotalTasks   int                 `json:"total_tasks"`
	PatchedTasks int                 `json:"patched_tasks"`
	FailedTasks  int                 `json:"failed_tasks"`
	Tasks        []PatchCampaignTask `json:"tasks,omitempty"`
	CreatedAt    time.Time           `json:"created_at"`
}

// PatchCampaignTask is a single allowlisted package upgrade on one host inside a campaign.
type PatchCampaignTask struct {
	ID             string    `json:"id"`
	CampaignID     string    `json:"campaign_id"`
	AssetID        string    `json:"asset_id"`
	Hostname       string    `json:"hostname"`
	Ring           int       `json:"ring"`
	PackageName    string    `json:"package_name"`
	CurrentVersion string    `json:"current_version"`
	TargetVersion  string    `json:"target_version"`
	VulnIDs        []string  `json:"vuln_ids"`
	Status         string    `json:"status"` // queued | dry_run_ok | dispatched | running | patched | already_fixed | failed | skipped | rolled_back
	OutputLog      string    `json:"output_log,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}
