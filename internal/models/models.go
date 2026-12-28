package models

import "time"

// Asset represents a managed endpoint (server, VM, workstation, container host).
type Asset struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	AgentID         string     `json:"agent_id"`
	Hostname        string     `json:"hostname"`
	FQDN            string     `json:"fqdn"`
	OSFamily        string     `json:"os_family"`
	Distro          string     `json:"distro"`
	DistroRelease   string     `json:"distro_release"`
	OSBuildUBR      string     `json:"os_build_ubr"`
	KernelVersion   string     `json:"kernel_version"`
	Arch            string     `json:"arch"`
	IPAddrs         []string   `json:"ip_addrs"`
	Env             string     `json:"env"`
	Criticality     int        `json:"criticality"`
	InternetExposed bool       `json:"internet_exposed"`
	Status          string     `json:"status"`
	AgentVersion    string     `json:"agent_version"`
	LastSeenAt      *time.Time `json:"last_seen_at,omitempty"`
	Fingerprint      string     `json:"fingerprint"`
	CreatedAt        time.Time  `json:"created_at"`
	Online           bool       `json:"online"`
	OpenFindings     int        `json:"open_findings"`
	CriticalFindings int        `json:"critical_findings"`
	FixedFindings    int        `json:"fixed_findings"`
	RemovedFindings  int        `json:"removed_findings"`
	PendingReboot    bool       `json:"pending_reboot"`
}

// TokenEnrolledHost links an enrollment token to a server/VM and its IP addresses.
type TokenEnrolledHost struct {
	AssetID  string   `json:"asset_id"`
	Hostname string   `json:"hostname"`
	IPAddrs  []string `json:"ip_addrs"`
	Distro   string   `json:"distro"`
	Online   bool     `json:"online"`
}

// EnrollmentToken authorizes new agents to enroll into the platform.
type EnrollmentToken struct {
	ID            string              `json:"id"`
	Token         string              `json:"token"`
	Label         string              `json:"label"`
	Env           string              `json:"env"`
	ExpiresAt     time.Time           `json:"expires_at"`
	MaxUses       int                 `json:"max_uses"`
	UsesCount     int                 `json:"uses_count"`
	AllowedCIDRs  []string            `json:"allowed_cidrs,omitempty"`
	EnrolledHosts []TokenEnrolledHost `json:"enrolled_hosts,omitempty"`
	CreatedAt     time.Time           `json:"created_at"`
}

// AssetContext holds host-level OS, kernel, and identity metadata reported by an agent.
type AssetContext struct {
	Hostname      string   `json:"hostname"`
	FQDN          string   `json:"fqdn"`
	OSFamily      string   `json:"os_family"`
	Distro        string   `json:"distro"`
	DistroRelease string   `json:"distro_release"`
	OSBuildUBR    string   `json:"os_build_ubr"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	IPAddrs       []string `json:"ip_addrs"`
	AgentVersion  string   `json:"agent_version"`
	Fingerprint   string   `json:"fingerprint"`
}

// InventoryItem represents a single normalized package, dependency, or service entry.
type InventoryItem struct {
	ID             string         `json:"id"`
	AssetID        string         `json:"asset_id"`
	CollectorScope string         `json:"collector_scope"`
	ItemKey        string         `json:"item_key"`
	ItemType       string         `json:"item_type"`
	Ecosystem      string         `json:"ecosystem"`
	Name           string         `json:"name"`
	SourcePkg      string         `json:"source_pkg"`
	PURLBase       string         `json:"purl_base"`
	Version        string         `json:"version"`
	EVR            string         `json:"evr"`
	Arch           string         `json:"arch"`
	InstallPath    string         `json:"install_path"`
	Confidence     string         `json:"confidence"`
	SHA256         string         `json:"sha256"`
	RunningStale   bool           `json:"running_stale"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// InventoryReport is the payload sent by an endpoint agent per collector scope.
type InventoryReport struct {
	AgentID        string          `json:"agent_id"`
	AssetID        string          `json:"asset_id"`
	CollectorScope string          `json:"collector_scope"`
	Seq            int64           `json:"seq"`
	BaseHash       string          `json:"base_hash"`
	ResultHash     string          `json:"result_hash"`
	Status         string          `json:"status"`
	OSInfo         AssetContext    `json:"os_info"`
	Items          []InventoryItem `json:"items"`
	DeltaMode      string          `json:"delta_mode"`
}

// Advisory represents a normalized vulnerability advisory from OSS/vendor feeds.
type Advisory struct {
	ID              string           `json:"id"`
	VulnID          string           `json:"vuln_id"`
	Source          string           `json:"source"`
	Ecosystem       string           `json:"ecosystem"`
	Distro          string           `json:"distro"`
	DistroRelease   string           `json:"distro_release"`
	PackageName     string           `json:"package_name"`
	SourcePkg       string           `json:"source_pkg"`
	PURLBase        string           `json:"purl_base"`
	VersionScheme   string           `json:"version_scheme"`
	AffectedRange   string           `json:"affected_range"`
	FixedVersion    string           `json:"fixed_version"`
	CVSSScore       float64          `json:"cvss_score"`
	CVSSVector      string           `json:"cvss_vector,omitempty"`
	EPSSScore       float64          `json:"epss_score"`
	IsKEV           bool             `json:"is_kev"`
	Severity        string           `json:"severity"`
	Summary         string           `json:"summary"`
	Description     string           `json:"description,omitempty"`
	CWEIDs          []string         `json:"cwe_ids,omitempty"`
	Impact          string           `json:"impact,omitempty"`
	Recommendation  string           `json:"recommendation,omitempty"`
	AffectedConfigs []map[string]any `json:"affected_configs,omitempty"`
	References      []string         `json:"references_urls,omitempty"`
	Aliases         []string         `json:"aliases,omitempty"`
	PublishedAt     time.Time        `json:"published_at"`
	ModifiedAt      time.Time        `json:"modified_at"`
	Status          string           `json:"status"`
}

// Finding represents an asset-to-advisory vulnerability detection.
type Finding struct {
	ID               string    `json:"id"`
	AssetID          string    `json:"asset_id"`
	Hostname         string    `json:"hostname"`
	Distro           string    `json:"distro"`
	DistroRelease    string    `json:"distro_release"`
	VulnID           string    `json:"vuln_id"`
	AdvisoryID       string    `json:"advisory_id"`
	PackageName      string    `json:"package_name"`
	InstalledVersion string    `json:"installed_version"`
	FixedVersion     string    `json:"fixed_version"`
	MatchBasis       string    `json:"match_basis"`
	Confidence       string    `json:"confidence"`
	RiskScore        int       `json:"risk_score"`
	Severity         string    `json:"severity"`
	IsKEV            bool      `json:"is_kev"`
	CVSSScore        float64   `json:"cvss_score"`
	EPSSScore        float64   `json:"epss_score"`
	State            string     `json:"state"`
	Summary          string     `json:"summary"`
	ResolutionNote   string     `json:"resolution_note,omitempty"`
	ResolvedAt       *time.Time `json:"resolved_at,omitempty"`
	FirstSeenAt      time.Time  `json:"first_seen_at"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
}

// Notification represents a grouped alert or blast-radius notification.
type Notification struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	Severity      string    `json:"severity"`
	Title         string    `json:"title"`
	Message       string    `json:"message"`
	VulnID        string    `json:"vuln_id"`
	AffectedCount int       `json:"affected_count"`
	Acked         bool      `json:"acked"`
	CreatedAt     time.Time `json:"created_at"`
}

// AuditLog records immutable security, enrollment, scan, and admin actions.
type AuditLog struct {
	ID           string         `json:"id"`
	ActorType    string         `json:"actor_type"`
	ActorID      string         `json:"actor_id"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Details      map[string]any `json:"details,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// AgentCommand represents a control-plane command pushed to an endpoint agent.
type AgentCommand struct {
	ID        string         `json:"id"`
	AssetID   string         `json:"asset_id"`
	Type      string         `json:"type"` // scan_now, resync
	Payload   map[string]any `json:"payload,omitempty"`
	Status    string         `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
}

// --- Wave 1 Enterprise Models ---

// User represents a platform operator, analyst, approver, auditor, or viewer.
type User struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	FullName    string     `json:"full_name"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Permissions []string   `json:"permissions,omitempty"`
}

// SMTPSettings holds admin-only outbound email settings. Password is never returned in JSON.
type SMTPSettings struct {
	Enabled           bool      `json:"enabled"`
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	TLSMode           string    `json:"tls_mode"`
	Username          string    `json:"username"`
	PasswordSet       bool      `json:"password_set"`
	FromAddress       string    `json:"from_address"`
	FromName          string    `json:"from_name"`
	DefaultRecipients []string  `json:"default_recipients"`
	CooldownMinutes   int       `json:"cooldown_minutes"`
	DigestEnabled     bool      `json:"digest_enabled"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// AlertRule routes security and operational events to email or webhook channels.
type AlertRule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Channel     string    `json:"channel"`
	Target      string    `json:"target"`
	Events      []string  `json:"events"`
	MinSeverity string    `json:"min_severity"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// NotificationDelivery records an outbound email or webhook delivery attempt.
type NotificationDelivery struct {
	ID        string    `json:"id"`
	RuleID    string    `json:"rule_id,omitempty"`
	Channel   string    `json:"channel"`
	Target    string    `json:"target"`
	EventType string    `json:"event_type"`
	Subject   string    `json:"subject"`
	Status    string    `json:"status"`
	ErrorMsg  string    `json:"error_msg,omitempty"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"created_at"`
}

// BrandingSettings controls white-label company branding across UI and reports.
type BrandingSettings struct {
	CompanyName  string    `json:"company_name"`
	ProductName  string    `json:"product_name"`
	ReportTitle  string    `json:"report_title"`
	ReportFooter string    `json:"report_footer"`
	LogoDataURL  string    `json:"logo_data_url"`
	PrimaryColor string    `json:"primary_color"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// WatchlistItem tracks an urgent CVE across the fleet with honest waiting states.
type WatchlistItem struct {
	ID            string    `json:"id"`
	VulnID        string    `json:"vuln_id"`
	Label         string    `json:"label"`
	Notes         string    `json:"notes"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	Status        string    `json:"status"`
	AffectedHosts int       `json:"affected_hosts"`
	FixReadyHosts int       `json:"fix_ready_hosts"`
	Severity      string    `json:"severity"`
	IsKEV         bool      `json:"is_kev"`
	CVSSScore     float64   `json:"cvss_score"`
	Summary       string    `json:"summary"`
}

// JobRun tracks background feed syncs and scheduled job executions.
type JobRun struct {
	ID             string     `json:"id"`
	JobName        string     `json:"job_name"`
	Status         string     `json:"status"`
	ItemsProcessed int        `json:"items_processed"`
	ErrorMsg       string     `json:"error_msg,omitempty"`
	DurationMs     int        `json:"duration_ms"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// PackageVersionGroup summarizes one installed version of a package across hosts.
type PackageVersionGroup struct {
	Version    string   `json:"version"`
	HostCount  int      `json:"host_count"`
	Hostnames  []string `json:"hostnames"`
	AssetIDs   []string `json:"asset_ids"`
	OpenCVEs   int      `json:"open_cves"`
	MaxSev     string   `json:"max_severity"`
	FixReady   bool     `json:"fix_ready"`
	FixedVer   string   `json:"fixed_version,omitempty"`
	IsKEV      bool     `json:"is_kev"`
}

// PackageRollup provides a 3-level software inventory rollup (Package -> Versions -> Hosts).
type PackageRollup struct {
	Name          string                `json:"name"`
	Ecosystem     string                `json:"ecosystem"`
	TotalHosts    int                   `json:"total_hosts"`
	VersionCount  int                   `json:"version_count"`
	OpenCVEs      int                   `json:"open_cves"`
	FixReadyCount int                   `json:"fix_ready_count"`
	MaxSeverity   string                `json:"max_severity"`
	IsKEV         bool                  `json:"is_kev"`
	Versions      []PackageVersionGroup `json:"versions"`
}

// AttentionItem surfaces urgent operational or security actions on the Overview view.
type AttentionItem struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // stale_host, tls_expiring, kev_open, feed_stale
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	AssetID   string    `json:"asset_id,omitempty"`
	VulnID    string    `json:"vuln_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// ReportJob records an exported Nessus-style CSV or XLSX report.
type ReportJob struct {
	ID          string         `json:"id"`
	RequestedBy string         `json:"requested_by"`
	Format      string         `json:"format"`
	Scope       string         `json:"scope"`
	Filters     map[string]any `json:"filters,omitempty"`
	RowCount    int            `json:"row_count"`
	SizeBytes   int            `json:"size_bytes"`
	CreatedAt   time.Time      `json:"created_at"`
}
