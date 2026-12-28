package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/patchguard/patchguard/internal/models"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrInvalidToken is returned when an enrollment or agent token is invalid or expired.
	ErrInvalidToken = errors.New("invalid or expired token")
)

// DashboardSummary aggregates executive posture metrics for the web console.
type DashboardSummary struct {
	TotalAssets       int                   `json:"total_assets"`
	OnlineAssets      int                   `json:"online_assets"`
	OpenFindings      int                   `json:"open_findings"`
	CriticalFindings  int                   `json:"critical_findings"`
	HighFindings      int                   `json:"high_findings"`
	MediumFindings    int                   `json:"medium_findings"`
	LowFindings       int                   `json:"low_findings"`
	KEVFindings       int                   `json:"kev_findings"`
	TotalAdvisories   int                   `json:"total_advisories"`
	UnackedAlerts     int                   `json:"unacked_alerts"`
	OSDistribution    map[string]int        `json:"os_distribution"`
	SeverityBreakdown map[string]int        `json:"severity_breakdown"`
	RecentAlerts      []models.Notification `json:"recent_alerts"`
}

// Store wraps pgxpool and provides all persistence operations for PatchGuard.
type Store struct {
	pool *pgxpool.Pool
}

// New creates a new PostgreSQL connection pool and verifies connectivity.
func New(ctx context.Context, databaseURL string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 20
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases pool connections.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping verifies database availability.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// ApplyMigration executes all *.sql schema migrations in the target directory idempotently in sorted order.
func (s *Store) ApplyMigration(ctx context.Context, sqlFilePath string) error {
	dir := filepath.Dir(sqlFilePath)
	if info, err := os.Stat(sqlFilePath); err == nil && info.IsDir() {
		dir = sqlFilePath
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read migrations dir %s: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", f, err)
		}
		if _, err := s.pool.Exec(ctx, string(raw)); err != nil {
			return fmt.Errorf("exec migration %s: %w", f, err)
		}
	}
	return nil
}

// HashToken returns the lowercase hex SHA-256 hash of a bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateRandomToken generates a cryptographically random hex token.
func GenerateRandomToken(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	if prefix != "" {
		return prefix + hex.EncodeToString(buf), nil
	}
	return hex.EncodeToString(buf), nil
}

// EnsureBootstrapToken idempotently ensures a configured demo/bootstrap enrollment token exists.
func (s *Store) EnsureBootstrapToken(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO enrollment_tokens (token, label, env, expires_at, max_uses, uses_count)
		VALUES ($1, 'bootstrap-demo', 'dev', NOW() + INTERVAL '365 days', 1000, 0)
		ON CONFLICT (token) DO NOTHING
	`, token)
	return err
}

// CreateToken inserts a new enrollment token for onboarding agents.
func (s *Store) CreateToken(ctx context.Context, label, env string, ttlHours, maxUses int) (models.EnrollmentToken, error) {
	if ttlHours <= 0 {
		ttlHours = 24
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	if env == "" {
		env = "prod"
	}
	raw, err := GenerateRandomToken("pg_enr_", 18)
	if err != nil {
		return models.EnrollmentToken{}, err
	}
	expiresAt := time.Now().UTC().Add(time.Duration(ttlHours) * time.Hour)

	var t models.EnrollmentToken
	err = s.pool.QueryRow(ctx, `
		INSERT INTO enrollment_tokens (token, label, env, expires_at, max_uses, uses_count)
		VALUES ($1, $2, $3, $4, $5, 0)
		RETURNING id::text, token, label, env, expires_at, max_uses, uses_count, created_at
	`, raw, label, env, expiresAt, maxUses).Scan(
		&t.ID, &t.Token, &t.Label, &t.Env, &t.ExpiresAt, &t.MaxUses, &t.UsesCount, &t.CreatedAt,
	)
	return t, err
}

// ListTokens returns enrollment tokens ordered newest first.
func (s *Store) ListTokens(ctx context.Context) ([]models.EnrollmentToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, token, label, env, expires_at, max_uses, uses_count, COALESCE(allowed_cidrs, '{}'), created_at
		FROM enrollment_tokens
		ORDER BY created_at DESC
		LIMIT 200
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.EnrollmentToken, 0)
	byID := make(map[string]int)
	for rows.Next() {
		var t models.EnrollmentToken
		if err := rows.Scan(&t.ID, &t.Token, &t.Label, &t.Env, &t.ExpiresAt, &t.MaxUses, &t.UsesCount, &t.AllowedCIDRs, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.EnrolledHosts = make([]models.TokenEnrolledHost, 0)
		byID[t.ID] = len(out)
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Map enrolled servers & IPs back to each token.
	aRows, err := s.pool.Query(ctx, `
		SELECT enrollment_token_id::text, id::text, hostname, ip_addrs, distro,
		       (last_seen_at IS NOT NULL AND last_seen_at > NOW() - INTERVAL '3 minutes') AS online
		FROM assets
		WHERE enrollment_token_id IS NOT NULL
		ORDER BY last_seen_at DESC NULLS LAST, hostname ASC
	`)
	if err == nil {
		defer aRows.Close()
		for aRows.Next() {
			var tokID string
			var h models.TokenEnrolledHost
			if err := aRows.Scan(&tokID, &h.AssetID, &h.Hostname, &h.IPAddrs, &h.Distro, &h.Online); err == nil {
				if idx, ok := byID[tokID]; ok {
					if h.IPAddrs == nil {
						h.IPAddrs = []string{}
					}
					out[idx].EnrolledHosts = append(out[idx].EnrolledHosts, h)
				}
			}
		}
	}
	return out, nil
}

// DeleteToken deletes an enrollment token by UUID.
func (s *Store) DeleteToken(ctx context.Context, id string) (string, bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return "", false, nil
	}
	var label string
	err := s.pool.QueryRow(ctx, `DELETE FROM enrollment_tokens WHERE id = $1::uuid RETURNING label`, id).Scan(&label)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return label, true, nil
}

// EnrollAsset validates an enrollment token, registers or re-links an asset,
// and detects VM clones when a distinct agent_id shares an existing fingerprint.
func (s *Store) EnrollAsset(ctx context.Context, enrollToken, agentID string, osInfo models.AssetContext, agentTokenHash string) (models.Asset, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return models.Asset{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tokenID, tokenEnv string
	err = tx.QueryRow(ctx, `
		UPDATE enrollment_tokens
		SET uses_count = uses_count + 1
		WHERE token = $1
		  AND expires_at > NOW()
		  AND uses_count < max_uses
		  AND NOT EXISTS (
		      SELECT 1 FROM assets a
		      WHERE a.enrollment_token_id = enrollment_tokens.id
		        AND a.agent_id <> $2
		  )
		RETURNING id::text, env
	`, enrollToken, agentID).Scan(&tokenID, &tokenEnv)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.Asset{}, false, ErrInvalidToken
		}
		return models.Asset{}, false, err
	}

	if agentID == "" {
		agentID = "agent-" + uuid.NewString()
	}
	hostname := osInfo.Hostname
	if hostname == "" {
		hostname = "unknown-host"
	}
	osFamily := osInfo.OSFamily
	if osFamily == "" {
		osFamily = "linux"
	}
	ips := osInfo.IPAddrs
	if ips == nil {
		ips = []string{}
	}
	agentVer := osInfo.AgentVersion
	if agentVer == "" {
		agentVer = "0.1.0"
	}

	cloneDetected := false
	if osInfo.Fingerprint != "" {
		var existingAgentID string
		err = tx.QueryRow(ctx, `
			SELECT agent_id FROM assets
			WHERE fingerprint = $1 AND agent_id <> $2
			LIMIT 1
		`, osInfo.Fingerprint, agentID).Scan(&existingAgentID)
		if err == nil && existingAgentID != "" {
			cloneDetected = true
		}
	}

	var a models.Asset
	err = tx.QueryRow(ctx, `
		INSERT INTO assets (
			agent_id, agent_token_hash, enrollment_token_id, hostname, fqdn, os_family, distro, distro_release,
			os_build_ubr, kernel_version, arch, ip_addrs, env, agent_version, last_seen_at, fingerprint, status
		) VALUES (
			$1, $2, $3::uuid, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13, $14, NOW(), $15, 'active'
		)
		ON CONFLICT (agent_id) DO UPDATE SET
			agent_token_hash = EXCLUDED.agent_token_hash,
			enrollment_token_id = EXCLUDED.enrollment_token_id,
			hostname = EXCLUDED.hostname,
			fqdn = EXCLUDED.fqdn,
			os_family = EXCLUDED.os_family,
			distro = EXCLUDED.distro,
			distro_release = EXCLUDED.distro_release,
			os_build_ubr = EXCLUDED.os_build_ubr,
			kernel_version = EXCLUDED.kernel_version,
			arch = EXCLUDED.arch,
			ip_addrs = EXCLUDED.ip_addrs,
			agent_version = EXCLUDED.agent_version,
			last_seen_at = NOW(),
			fingerprint = EXCLUDED.fingerprint,
			status = 'active'
		RETURNING id::text, tenant_id, agent_id, hostname, fqdn, os_family, distro, distro_release,
		          os_build_ubr, kernel_version, arch, ip_addrs, env, criticality, internet_exposed,
		          status, agent_version, last_seen_at, fingerprint, created_at
	`,
		agentID, agentTokenHash, tokenID, hostname, osInfo.FQDN, strings.ToLower(osFamily),
		strings.ToLower(osInfo.Distro), osInfo.DistroRelease, osInfo.OSBuildUBR,
		osInfo.KernelVersion, osInfo.Arch, ips, tokenEnv, agentVer, osInfo.Fingerprint,
	).Scan(
		&a.ID, &a.TenantID, &a.AgentID, &a.Hostname, &a.FQDN, &a.OSFamily, &a.Distro, &a.DistroRelease,
		&a.OSBuildUBR, &a.KernelVersion, &a.Arch, &a.IPAddrs, &a.Env, &a.Criticality, &a.InternetExposed,
		&a.Status, &a.AgentVersion, &a.LastSeenAt, &a.Fingerprint, &a.CreatedAt,
	)
	if err != nil {
		return models.Asset{}, false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return models.Asset{}, false, err
	}
	return a, cloneDetected, nil
}

// AuthenticateAgent resolves an asset from the SHA-256 hash of its bearer token.
func (s *Store) AuthenticateAgent(ctx context.Context, agentTokenHash string) (models.Asset, error) {
	if agentTokenHash == "" {
		return models.Asset{}, ErrInvalidToken
	}
	var a models.Asset
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, tenant_id, agent_id, hostname, fqdn, os_family, distro, distro_release,
		       os_build_ubr, kernel_version, arch, ip_addrs, env, criticality, internet_exposed,
		       status, agent_version, last_seen_at, fingerprint, created_at
		FROM assets
		WHERE agent_token_hash = $1
	`, agentTokenHash).Scan(
		&a.ID, &a.TenantID, &a.AgentID, &a.Hostname, &a.FQDN, &a.OSFamily, &a.Distro, &a.DistroRelease,
		&a.OSBuildUBR, &a.KernelVersion, &a.Arch, &a.IPAddrs, &a.Env, &a.Criticality, &a.InternetExposed,
		&a.Status, &a.AgentVersion, &a.LastSeenAt, &a.Fingerprint, &a.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.Asset{}, ErrInvalidToken
		}
		return models.Asset{}, err
	}
	return a, nil
}

// TouchAssetHeartbeat updates last_seen_at and ensures status is active.
func (s *Store) TouchAssetHeartbeat(ctx context.Context, assetID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE assets SET last_seen_at = NOW(), status = 'active' WHERE id = $1
	`, assetID)
	return err
}

// ListAssets returns all assets ordered by hostname.
func (s *Store) ListAssets(ctx context.Context) ([]models.Asset, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id::text, a.tenant_id, a.agent_id, a.hostname, a.fqdn, a.os_family, a.distro, a.distro_release,
		       a.os_build_ubr, a.kernel_version, a.arch, a.ip_addrs, a.env, a.criticality, a.internet_exposed,
		       a.status, a.agent_version, a.last_seen_at, a.fingerprint, a.created_at, a.pending_reboot,
		       COALESCE(fc.open_findings, 0),
		       COALESCE(fc.critical_findings, 0),
		       COALESCE(fc.fixed_findings, 0),
		       COALESCE(fc.removed_findings, 0)
		FROM assets a
		LEFT JOIN (
			SELECT asset_id,
			       COUNT(*) FILTER (WHERE state = 'open') AS open_findings,
			       COUNT(*) FILTER (WHERE state = 'open' AND LOWER(severity) = 'critical') AS critical_findings,
			       COUNT(*) FILTER (WHERE state = 'fixed') AS fixed_findings,
			       COUNT(*) FILTER (WHERE state = 'removed') AS removed_findings
			FROM findings
			GROUP BY asset_id
		) fc ON fc.asset_id = a.id
		ORDER BY a.created_at DESC, a.hostname ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Asset, 0)
	for rows.Next() {
		var a models.Asset
		if err := rows.Scan(
			&a.ID, &a.TenantID, &a.AgentID, &a.Hostname, &a.FQDN, &a.OSFamily, &a.Distro, &a.DistroRelease,
			&a.OSBuildUBR, &a.KernelVersion, &a.Arch, &a.IPAddrs, &a.Env, &a.Criticality, &a.InternetExposed,
			&a.Status, &a.AgentVersion, &a.LastSeenAt, &a.Fingerprint, &a.CreatedAt, &a.PendingReboot,
			&a.OpenFindings, &a.CriticalFindings, &a.FixedFindings, &a.RemovedFindings,
		); err != nil {
			return nil, err
		}
		if a.IPAddrs == nil {
			a.IPAddrs = []string{}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAssetByID fetches a single asset by UUID.
func (s *Store) GetAssetByID(ctx context.Context, id string) (models.Asset, error) {
	var a models.Asset
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, tenant_id, agent_id, hostname, fqdn, os_family, distro, distro_release,
		       os_build_ubr, kernel_version, arch, ip_addrs, env, criticality, internet_exposed,
		       status, agent_version, last_seen_at, fingerprint, created_at
		FROM assets
		WHERE id = $1
	`, id).Scan(
		&a.ID, &a.TenantID, &a.AgentID, &a.Hostname, &a.FQDN, &a.OSFamily, &a.Distro, &a.DistroRelease,
		&a.OSBuildUBR, &a.KernelVersion, &a.Arch, &a.IPAddrs, &a.Env, &a.Criticality, &a.InternetExposed,
		&a.Status, &a.AgentVersion, &a.LastSeenAt, &a.Fingerprint, &a.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.Asset{}, ErrNotFound
		}
		return models.Asset{}, err
	}
	if a.IPAddrs == nil {
		a.IPAddrs = []string{}
	}
	return a, nil
}

// DeleteAsset removes an asset and its cascaded inventory, snapshots, findings, and commands.
func (s *Store) DeleteAsset(ctx context.Context, id string) (string, bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return "", false, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var hostname string
	err = tx.QueryRow(ctx, `
		DELETE FROM assets
		WHERE id = $1
		RETURNING hostname
	`, id).Scan(&hostname)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return hostname, true, nil
}

// IngestInventory persists an agent InventoryReport for a single collector_scope.
// Old items in that scope are ONLY pruned when status == "ok" and delta_mode == "full",
// so partial/failed scans never falsely drop inventory or close findings.
func (s *Store) IngestInventory(ctx context.Context, assetID string, report models.InventoryReport) (models.Asset, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return models.Asset{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	scope := report.CollectorScope
	if scope == "" {
		scope = "os_pkg"
	}
	status := report.Status
	if status == "" {
		status = "ok"
	}
	deltaMode := report.DeltaMode
	if deltaMode == "" {
		deltaMode = "full"
	}

	// Update host OS context if supplied.
	ips := report.OSInfo.IPAddrs
	if ips == nil {
		ips = []string{}
	}
	var asset models.Asset
	err = tx.QueryRow(ctx, `
		UPDATE assets SET
			hostname       = CASE WHEN $2 <> '' THEN $2 ELSE hostname END,
			fqdn           = CASE WHEN $3 <> '' THEN $3 ELSE fqdn END,
			os_family      = CASE WHEN $4 <> '' THEN $4 ELSE os_family END,
			distro         = CASE WHEN $5 <> '' THEN $5 ELSE distro END,
			distro_release = CASE WHEN $6 <> '' THEN $6 ELSE distro_release END,
			os_build_ubr   = CASE WHEN $7 <> '' THEN $7 ELSE os_build_ubr END,
			kernel_version = CASE WHEN $8 <> '' THEN $8 ELSE kernel_version END,
			arch           = CASE WHEN $9 <> '' THEN $9 ELSE arch END,
			ip_addrs       = CASE WHEN array_length($10::text[], 1) > 0 THEN $10::text[] ELSE ip_addrs END,
			agent_version  = CASE WHEN $11 <> '' THEN $11 ELSE agent_version END,
			fingerprint    = CASE WHEN $12 <> '' THEN $12 ELSE fingerprint END,
			last_seen_at   = NOW(),
			status         = 'active'
		WHERE id = $1
		RETURNING id::text, tenant_id, agent_id, hostname, fqdn, os_family, distro, distro_release,
		          os_build_ubr, kernel_version, arch, ip_addrs, env, criticality, internet_exposed,
		          status, agent_version, last_seen_at, fingerprint, created_at
	`,
		assetID, report.OSInfo.Hostname, report.OSInfo.FQDN, strings.ToLower(report.OSInfo.OSFamily),
		strings.ToLower(report.OSInfo.Distro), report.OSInfo.DistroRelease, report.OSInfo.OSBuildUBR,
		report.OSInfo.KernelVersion, report.OSInfo.Arch, ips, report.OSInfo.AgentVersion, report.OSInfo.Fingerprint,
	).Scan(
		&asset.ID, &asset.TenantID, &asset.AgentID, &asset.Hostname, &asset.FQDN, &asset.OSFamily, &asset.Distro, &asset.DistroRelease,
		&asset.OSBuildUBR, &asset.KernelVersion, &asset.Arch, &asset.IPAddrs, &asset.Env, &asset.Criticality, &asset.InternetExposed,
		&asset.Status, &asset.AgentVersion, &asset.LastSeenAt, &asset.Fingerprint, &asset.CreatedAt,
	)
	if err != nil {
		return models.Asset{}, 0, err
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO inventory_snapshots (asset_id, collector_scope, seq, delta_mode, base_hash, result_hash, status, item_count)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, assetID, scope, report.Seq, deltaMode, report.BaseHash, report.ResultHash, status, len(report.Items))
	if err != nil {
		return models.Asset{}, 0, err
	}

	keepKeys := make([]string, 0, len(report.Items))
	for _, it := range report.Items {
		itemKey := it.ItemKey
		if itemKey == "" {
			itemKey = fmt.Sprintf("%s:%s:%s:%s", it.ItemType, it.Name, it.Arch, it.InstallPath)
		}
		itemType := it.ItemType
		if itemType == "" {
			itemType = "os_pkg"
		}
		confidence := it.Confidence
		if confidence == "" {
			confidence = "exact"
		}
		metaBytes := []byte("{}")
		if it.Metadata != nil {
			if b, merr := json.Marshal(it.Metadata); merr == nil {
				metaBytes = b
			}
		}
		keepKeys = append(keepKeys, itemKey)

		_, err = tx.Exec(ctx, `
			INSERT INTO inventory_items_current (
				asset_id, collector_scope, item_key, item_type, ecosystem, name, source_pkg,
				purl_base, version, evr, arch, install_path, confidence, sha256, running_stale, metadata, updated_at
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7,
				$8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb, NOW()
			)
			ON CONFLICT (asset_id, collector_scope, item_key) DO UPDATE SET
				item_type     = EXCLUDED.item_type,
				ecosystem     = EXCLUDED.ecosystem,
				name          = EXCLUDED.name,
				source_pkg    = EXCLUDED.source_pkg,
				purl_base     = EXCLUDED.purl_base,
				version       = EXCLUDED.version,
				evr           = EXCLUDED.evr,
				arch          = EXCLUDED.arch,
				install_path  = EXCLUDED.install_path,
				confidence    = EXCLUDED.confidence,
				sha256        = EXCLUDED.sha256,
				running_stale = EXCLUDED.running_stale,
				metadata      = EXCLUDED.metadata,
				updated_at    = NOW()
		`,
			assetID, scope, itemKey, itemType, it.Ecosystem, it.Name, it.SourcePkg,
			it.PURLBase, it.Version, it.EVR, it.Arch, it.InstallPath, confidence,
			it.SHA256, it.RunningStale, string(metaBytes),
		)
		if err != nil {
			return models.Asset{}, 0, err
		}
	}

	// Only prune vanished items on a complete, successful full snapshot for this scope.
	if status == "ok" && deltaMode == "full" {
		if len(keepKeys) == 0 {
			_, err = tx.Exec(ctx, `
				DELETE FROM inventory_items_current WHERE asset_id = $1 AND collector_scope = $2
			`, assetID, scope)
		} else {
			_, err = tx.Exec(ctx, `
				DELETE FROM inventory_items_current
				WHERE asset_id = $1 AND collector_scope = $2 AND NOT (item_key = ANY($3::text[]))
			`, assetID, scope, keepKeys)
		}
		if err != nil {
			return models.Asset{}, 0, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return models.Asset{}, 0, err
	}
	return asset, len(report.Items), nil
}

// ListInventoryByAsset fetches current inventory items for an asset (optionally filtered by scope).
func (s *Store) ListInventoryByAsset(ctx context.Context, assetID, scope string) ([]models.InventoryItem, error) {
	query := `
		SELECT id::text, asset_id::text, collector_scope, item_key, item_type, ecosystem, name,
		       source_pkg, purl_base, version, evr, arch, install_path, confidence, sha256,
		       running_stale, metadata, updated_at
		FROM inventory_items_current
		WHERE asset_id = $1
	`
	args := []any{assetID}
	if scope != "" {
		query += ` AND collector_scope = $2`
		args = append(args, scope)
	}
	query += ` ORDER BY collector_scope ASC, name ASC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanInventoryRows(rows)
}

// InventorySearchHit represents an inventory item joined with its host asset metadata.
type InventorySearchHit struct {
	models.InventoryItem
	Hostname      string `json:"hostname"`
	Distro        string `json:"distro"`
	DistroRelease string `json:"distro_release"`
	AssetOnline   bool   `json:"asset_online"`
}

// GlobalSearchInventory searches across all enrolled assets' current packages, processes,
// hotfixes, services, and file paths.
func (s *Store) GlobalSearchInventory(ctx context.Context, q, scope string, limit int) ([]InventorySearchHit, error) {
	if limit <= 0 || limit > 300 {
		limit = 150
	}
	var where []string
	var args []any
	idx := 1

	if strings.TrimSpace(q) != "" {
		where = append(where, fmt.Sprintf(
			"(i.name ILIKE $%d OR i.version ILIKE $%d OR i.install_path ILIKE $%d OR i.ecosystem ILIKE $%d OR a.hostname ILIKE $%d)",
			idx, idx, idx, idx, idx,
		))
		args = append(args, "%"+strings.TrimSpace(q)+"%")
		idx++
	}
	if strings.TrimSpace(scope) != "" && scope != "all" {
		where = append(where, fmt.Sprintf("i.collector_scope = $%d", idx))
		args = append(args, strings.TrimSpace(scope))
		idx++
	}

	sqlStr := `
		SELECT i.id::text, i.asset_id::text, i.collector_scope, i.item_key, i.item_type, i.ecosystem, i.name,
		       i.source_pkg, i.purl_base, i.version, i.evr, i.arch, i.install_path, i.confidence, i.sha256,
		       i.running_stale, i.metadata, i.updated_at,
		       a.hostname, a.distro, a.distro_release,
		       (a.last_seen_at IS NOT NULL AND a.last_seen_at > NOW() - INTERVAL '3 minutes') AS asset_online
		FROM inventory_items_current i
		JOIN assets a ON a.id = i.asset_id
	`
	if len(where) > 0 {
		sqlStr += " WHERE " + strings.Join(where, " AND ")
	}
	sqlStr += fmt.Sprintf(" ORDER BY i.updated_at DESC, i.name ASC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := s.pool.Query(ctx, sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]InventorySearchHit, 0)
	for rows.Next() {
		var h InventorySearchHit
		var metaRaw []byte
		if err := rows.Scan(
			&h.ID, &h.AssetID, &h.CollectorScope, &h.ItemKey, &h.ItemType, &h.Ecosystem, &h.Name,
			&h.SourcePkg, &h.PURLBase, &h.Version, &h.EVR, &h.Arch, &h.InstallPath, &h.Confidence, &h.SHA256,
			&h.RunningStale, &metaRaw, &h.UpdatedAt,
			&h.Hostname, &h.Distro, &h.DistroRelease, &h.AssetOnline,
		); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			_ = json.Unmarshal(metaRaw, &h.Metadata)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ListAllInventoryByAsset returns all current inventory items grouped by asset ID.
func (s *Store) ListAllInventoryByAsset(ctx context.Context) (map[string][]models.InventoryItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, asset_id::text, collector_scope, item_key, item_type, ecosystem, name,
		       source_pkg, purl_base, version, evr, arch, install_path, confidence, sha256,
		       running_stale, metadata, updated_at
		FROM inventory_items_current
		ORDER BY asset_id ASC, name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items, err := scanInventoryRows(rows)
	if err != nil {
		return nil, err
	}
	grouped := make(map[string][]models.InventoryItem)
	for _, it := range items {
		grouped[it.AssetID] = append(grouped[it.AssetID], it)
	}
	return grouped, nil
}

func scanInventoryRows(rows pgx.Rows) ([]models.InventoryItem, error) {
	out := make([]models.InventoryItem, 0)
	for rows.Next() {
		var it models.InventoryItem
		var metaRaw []byte
		if err := rows.Scan(
			&it.ID, &it.AssetID, &it.CollectorScope, &it.ItemKey, &it.ItemType, &it.Ecosystem, &it.Name,
			&it.SourcePkg, &it.PURLBase, &it.Version, &it.EVR, &it.Arch, &it.InstallPath, &it.Confidence,
			&it.SHA256, &it.RunningStale, &metaRaw, &it.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			_ = json.Unmarshal(metaRaw, &it.Metadata)
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// UpsertAdvisory inserts or updates a single advisory record.
func (s *Store) UpsertAdvisory(ctx context.Context, adv models.Advisory) (models.Advisory, error) {
	if adv.Source == "" {
		adv.Source = "seed"
	}
	if adv.VersionScheme == "" {
		adv.VersionScheme = "generic"
	}
	if adv.Severity == "" {
		adv.Severity = "medium"
	}
	if adv.Status == "" {
		adv.Status = "active"
	}
	if adv.PublishedAt.IsZero() {
		adv.PublishedAt = time.Now().UTC()
	}
	if adv.ModifiedAt.IsZero() {
		adv.ModifiedAt = adv.PublishedAt
	}

	cfgBytes, _ := json.Marshal(adv.AffectedConfigs)
	if len(cfgBytes) == 0 || string(cfgBytes) == "null" {
		cfgBytes = []byte("[]")
	}
	cweIDs := adv.CWEIDs
	if cweIDs == nil {
		cweIDs = []string{}
	}
	refs := adv.References
	if refs == nil {
		refs = []string{}
	}
	aliases := adv.Aliases
	if aliases == nil {
		aliases = []string{}
	}

	var out models.Advisory
	var outCfgRaw []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO advisories (
			vuln_id, source, ecosystem, distro, distro_release, package_name, source_pkg,
			purl_base, version_scheme, affected_range, fixed_version, cvss_score, epss_score,
			is_kev, severity, summary, published_at, modified_at, status,
			description, cvss_vector, cwe_ids, impact, recommendation, affected_configs, references_urls, aliases
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13,
			$14, $15, $16, $17, $18, $19,
			$20, $21, $22, $23, $24, $25, $26, $27
		)
		ON CONFLICT (vuln_id, source, ecosystem, distro, distro_release, package_name) DO UPDATE SET
			source_pkg       = EXCLUDED.source_pkg,
			purl_base        = EXCLUDED.purl_base,
			version_scheme   = EXCLUDED.version_scheme,
			affected_range   = EXCLUDED.affected_range,
			fixed_version    = EXCLUDED.fixed_version,
			cvss_score       = GREATEST(advisories.cvss_score, EXCLUDED.cvss_score),
			epss_score       = GREATEST(advisories.epss_score, EXCLUDED.epss_score),
			is_kev           = advisories.is_kev OR EXCLUDED.is_kev,
			severity         = EXCLUDED.severity,
			summary          = COALESCE(NULLIF(EXCLUDED.summary, ''), advisories.summary),
			modified_at      = EXCLUDED.modified_at,
			status           = EXCLUDED.status,
			description      = COALESCE(NULLIF(EXCLUDED.description, ''), advisories.description),
			cvss_vector      = COALESCE(NULLIF(EXCLUDED.cvss_vector, ''), advisories.cvss_vector),
			cwe_ids          = CASE WHEN cardinality(EXCLUDED.cwe_ids) > 0 THEN EXCLUDED.cwe_ids ELSE advisories.cwe_ids END,
			impact           = COALESCE(NULLIF(EXCLUDED.impact, ''), advisories.impact),
			recommendation   = COALESCE(NULLIF(EXCLUDED.recommendation, ''), advisories.recommendation),
			affected_configs = CASE WHEN jsonb_array_length(EXCLUDED.affected_configs) > 0 THEN EXCLUDED.affected_configs ELSE advisories.affected_configs END,
			references_urls  = CASE WHEN cardinality(EXCLUDED.references_urls) > 0 THEN EXCLUDED.references_urls ELSE advisories.references_urls END,
			aliases          = CASE WHEN cardinality(EXCLUDED.aliases) > 0 THEN EXCLUDED.aliases ELSE advisories.aliases END
		RETURNING id::text, vuln_id, source, ecosystem, distro, distro_release, package_name, source_pkg,
		          purl_base, version_scheme, affected_range, fixed_version, cvss_score, epss_score,
		          is_kev, severity, summary, published_at, modified_at, status,
		          description, cvss_vector, cwe_ids, impact, recommendation, affected_configs, references_urls, aliases
	`,
		adv.VulnID, adv.Source, adv.Ecosystem, strings.ToLower(adv.Distro), adv.DistroRelease,
		adv.PackageName, adv.SourcePkg, adv.PURLBase, adv.VersionScheme, adv.AffectedRange,
		adv.FixedVersion, adv.CVSSScore, adv.EPSSScore, adv.IsKEV, strings.ToLower(adv.Severity),
		adv.Summary, adv.PublishedAt, adv.ModifiedAt, adv.Status,
		adv.Description, adv.CVSSVector, cweIDs, adv.Impact, adv.Recommendation, cfgBytes, refs, aliases,
	).Scan(
		&out.ID, &out.VulnID, &out.Source, &out.Ecosystem, &out.Distro, &out.DistroRelease,
		&out.PackageName, &out.SourcePkg, &out.PURLBase, &out.VersionScheme, &out.AffectedRange,
		&out.FixedVersion, &out.CVSSScore, &out.EPSSScore, &out.IsKEV, &out.Severity,
		&out.Summary, &out.PublishedAt, &out.ModifiedAt, &out.Status,
		&out.Description, &out.CVSSVector, &out.CWEIDs, &out.Impact, &out.Recommendation, &outCfgRaw, &out.References, &out.Aliases,
	)
	if err == nil && len(outCfgRaw) > 0 {
		_ = json.Unmarshal(outCfgRaw, &out.AffectedConfigs)
	}
	return out, err
}

// UpsertAdvisories persists a batch of advisories.
func (s *Store) UpsertAdvisories(ctx context.Context, advs []models.Advisory) (int, error) {
	count := 0
	for _, adv := range advs {
		if _, err := s.UpsertAdvisory(ctx, adv); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// ListAdvisories returns advisories with optional search, KEV, and severity filters.
func (s *Store) ListAdvisories(ctx context.Context, search string, kevOnly bool, severity string) ([]models.Advisory, error) {
	var where []string
	var args []any
	idx := 1

	if search != "" {
		where = append(where, fmt.Sprintf("(vuln_id ILIKE $%d OR package_name ILIKE $%d OR summary ILIKE $%d)", idx, idx, idx))
		args = append(args, "%"+search+"%")
		idx++
	}
	if kevOnly {
		where = append(where, "is_kev = TRUE")
	}
	if severity != "" {
		where = append(where, fmt.Sprintf("LOWER(severity) = $%d", idx))
		args = append(args, strings.ToLower(severity))
		idx++
	}

	query := `
		SELECT id::text, vuln_id, source, ecosystem, distro, distro_release, package_name, source_pkg,
		       purl_base, version_scheme, affected_range, fixed_version, cvss_score, epss_score,
		       is_kev, severity, summary, published_at, modified_at, status,
		       description, cvss_vector, cwe_ids, impact, recommendation, affected_configs, references_urls, aliases
		FROM advisories
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY is_kev DESC, cvss_score DESC, modified_at DESC LIMIT 500"

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Advisory, 0)
	for rows.Next() {
		var a models.Advisory
		var cfgRaw []byte
		if err := rows.Scan(
			&a.ID, &a.VulnID, &a.Source, &a.Ecosystem, &a.Distro, &a.DistroRelease,
			&a.PackageName, &a.SourcePkg, &a.PURLBase, &a.VersionScheme, &a.AffectedRange,
			&a.FixedVersion, &a.CVSSScore, &a.EPSSScore, &a.IsKEV, &a.Severity,
			&a.Summary, &a.PublishedAt, &a.ModifiedAt, &a.Status,
			&a.Description, &a.CVSSVector, &a.CWEIDs, &a.Impact, &a.Recommendation, &cfgRaw, &a.References, &a.Aliases,
		); err != nil {
			return nil, err
		}
		if len(cfgRaw) > 0 {
			_ = json.Unmarshal(cfgRaw, &a.AffectedConfigs)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAdvisoryDetail fetches a single advisory by UUID or VulnID along with all affected fleet findings.
func (s *Store) GetAdvisoryDetail(ctx context.Context, idOrVuln string) (models.Advisory, []models.Finding, error) {
	var a models.Advisory
	var cfgRaw []byte
	var q string
	var arg any = idOrVuln

	if _, err := uuid.Parse(idOrVuln); err == nil {
		q = `SELECT id::text, vuln_id, source, ecosystem, distro, distro_release, package_name, source_pkg,
		            purl_base, version_scheme, affected_range, fixed_version, cvss_score, epss_score,
		            is_kev, severity, summary, published_at, modified_at, status,
		            description, cvss_vector, cwe_ids, impact, recommendation, affected_configs, references_urls, aliases
		     FROM advisories WHERE id = $1::uuid LIMIT 1`
	} else {
		q = `SELECT id::text, vuln_id, source, ecosystem, distro, distro_release, package_name, source_pkg,
		            purl_base, version_scheme, affected_range, fixed_version, cvss_score, epss_score,
		            is_kev, severity, summary, published_at, modified_at, status,
		            description, cvss_vector, cwe_ids, impact, recommendation, affected_configs, references_urls, aliases
		     FROM advisories WHERE LOWER(vuln_id) = LOWER($1) ORDER BY is_kev DESC, cvss_score DESC LIMIT 1`
	}

	err := s.pool.QueryRow(ctx, q, arg).Scan(
		&a.ID, &a.VulnID, &a.Source, &a.Ecosystem, &a.Distro, &a.DistroRelease,
		&a.PackageName, &a.SourcePkg, &a.PURLBase, &a.VersionScheme, &a.AffectedRange,
		&a.FixedVersion, &a.CVSSScore, &a.EPSSScore, &a.IsKEV, &a.Severity,
		&a.Summary, &a.PublishedAt, &a.ModifiedAt, &a.Status,
		&a.Description, &a.CVSSVector, &a.CWEIDs, &a.Impact, &a.Recommendation, &cfgRaw, &a.References, &a.Aliases,
	)
	if err != nil {
		return a, nil, err
	}
	if len(cfgRaw) > 0 {
		_ = json.Unmarshal(cfgRaw, &a.AffectedConfigs)
	}

	findings, ferr := s.ListFindings(ctx, "", "", false, a.VulnID, "")
	if ferr != nil {
		findings = []models.Finding{}
	}
	return a, findings, nil
}

// UpsertFindings stores matched findings while preserving operator states like accepted_risk / false_positive.
// Returns the subset of findings that are newly inserted (for real-time alert generation).
func (s *Store) UpsertFindings(ctx context.Context, findings []models.Finding) ([]models.Finding, error) {
	newlyCreated := make([]models.Finding, 0)
	for _, f := range findings {
		if f.State == "" {
			f.State = "open"
		}
		if f.Confidence == "" {
			f.Confidence = "exact"
		}
		var advID *string
		if f.AdvisoryID != "" {
			if _, err := uuid.Parse(f.AdvisoryID); err == nil {
				idCopy := f.AdvisoryID
				advID = &idCopy
			}
		}

		var out models.Finding
		var inserted bool
		err := s.pool.QueryRow(ctx, `
			INSERT INTO findings (
				asset_id, vuln_id, advisory_id, package_name, installed_version, fixed_version,
				match_basis, confidence, risk_score, severity, is_kev, cvss_score, epss_score,
				state, summary, first_seen_at, last_seen_at
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9, $10, $11, $12, $13,
				$14, $15, NOW(), NOW()
			)
			ON CONFLICT (asset_id, vuln_id, package_name) DO UPDATE SET
				advisory_id       = COALESCE(EXCLUDED.advisory_id, findings.advisory_id),
				installed_version = EXCLUDED.installed_version,
				fixed_version     = EXCLUDED.fixed_version,
				match_basis       = EXCLUDED.match_basis,
				confidence        = EXCLUDED.confidence,
				risk_score        = EXCLUDED.risk_score,
				severity          = EXCLUDED.severity,
				is_kev            = EXCLUDED.is_kev,
				cvss_score        = EXCLUDED.cvss_score,
				epss_score        = EXCLUDED.epss_score,
				summary           = EXCLUDED.summary,
				state             = CASE WHEN findings.state IN ('fixed', 'removed', 'verified') THEN 'open' ELSE findings.state END,
				resolution_note   = CASE WHEN findings.state IN ('fixed', 'removed', 'verified') THEN '' ELSE findings.resolution_note END,
				resolved_at       = CASE WHEN findings.state IN ('fixed', 'removed', 'verified') THEN NULL ELSE findings.resolved_at END,
				last_seen_at      = NOW()
			RETURNING id::text, asset_id::text, vuln_id, COALESCE(advisory_id::text, ''), package_name,
			          installed_version, fixed_version, match_basis, confidence, risk_score, severity,
			          is_kev, cvss_score, epss_score, state, summary, first_seen_at, last_seen_at,
			          (xmax = 0) AS inserted
		`,
			f.AssetID, f.VulnID, advID, f.PackageName, f.InstalledVersion, f.FixedVersion,
			f.MatchBasis, f.Confidence, f.RiskScore, strings.ToLower(f.Severity), f.IsKEV,
			f.CVSSScore, f.EPSSScore, f.State, f.Summary,
		).Scan(
			&out.ID, &out.AssetID, &out.VulnID, &out.AdvisoryID, &out.PackageName,
			&out.InstalledVersion, &out.FixedVersion, &out.MatchBasis, &out.Confidence, &out.RiskScore, &out.Severity,
			&out.IsKEV, &out.CVSSScore, &out.EPSSScore, &out.State, &out.Summary, &out.FirstSeenAt, &out.LastSeenAt,
			&inserted,
		)
		if err != nil {
			return newlyCreated, err
		}
		out.Hostname = f.Hostname
		out.Distro = f.Distro
		out.DistroRelease = f.DistroRelease
		if inserted {
			newlyCreated = append(newlyCreated, out)
		}
	}
	return newlyCreated, nil
}

// ListFindings queries findings joined with host metadata.
func (s *Store) ListFindings(ctx context.Context, state, severity string, kevOnly bool, assetID, vulnID string) ([]models.Finding, error) {
	var where []string
	var args []any
	idx := 1

	if state != "" {
		where = append(where, fmt.Sprintf("f.state = $%d", idx))
		args = append(args, strings.ToLower(state))
		idx++
	}
	if severity != "" {
		where = append(where, fmt.Sprintf("LOWER(f.severity) = $%d", idx))
		args = append(args, strings.ToLower(severity))
		idx++
	}
	if kevOnly {
		where = append(where, "f.is_kev = TRUE")
	}
	if assetID != "" {
		where = append(where, fmt.Sprintf("f.asset_id = $%d", idx))
		args = append(args, assetID)
		idx++
	}
	if vulnID != "" {
		where = append(where, fmt.Sprintf("f.vuln_id = $%d", idx))
		args = append(args, vulnID)
		idx++
	}

	query := `
		SELECT f.id::text, f.asset_id::text, a.hostname, a.distro, a.distro_release,
		       f.vuln_id, COALESCE(f.advisory_id::text, ''), f.package_name,
		       f.installed_version, f.fixed_version, f.match_basis, f.confidence,
		       f.risk_score, f.severity, f.is_kev, f.cvss_score, f.epss_score,
		       f.state, f.resolution_note, f.resolved_at, f.summary, f.first_seen_at, f.last_seen_at
		FROM findings f
		JOIN assets a ON a.id = f.asset_id
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY f.risk_score DESC, f.is_kev DESC, f.last_seen_at DESC LIMIT 1000"

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Finding, 0)
	for rows.Next() {
		var f models.Finding
		if err := rows.Scan(
			&f.ID, &f.AssetID, &f.Hostname, &f.Distro, &f.DistroRelease,
			&f.VulnID, &f.AdvisoryID, &f.PackageName,
			&f.InstalledVersion, &f.FixedVersion, &f.MatchBasis, &f.Confidence,
			&f.RiskScore, &f.Severity, &f.IsKEV, &f.CVSSScore, &f.EPSSScore,
			&f.State, &f.ResolutionNote, &f.ResolvedAt, &f.Summary, &f.FirstSeenAt, &f.LastSeenAt,
		); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ReconcileAssetFindings transitions open findings for an asset to 'fixed' if the package
// is still present at a non-vulnerable version, or 'removed' if the package is no longer installed.
func (s *Store) ReconcileAssetFindings(ctx context.Context, assetID string, currentItems []models.InventoryItem, matched []models.Finding) (int, int, error) {
	pkgVersions := make(map[string]string, len(currentItems))
	for _, it := range currentItems {
		switch strings.ToLower(it.ItemType) {
		case "service", "process", "network_interface", "dns", "system_info", "tls_cert":
			continue
		}
		switch strings.ToLower(it.CollectorScope) {
		case "services", "processes", "network":
			continue
		}
		if name := strings.ToLower(strings.TrimSpace(it.Name)); name != "" {
			pkgVersions[name] = it.Version
		}
		if src := strings.ToLower(strings.TrimSpace(it.SourcePkg)); src != "" {
			if _, exists := pkgVersions[src]; !exists {
				pkgVersions[src] = it.Version
			}
		}
	}

	matchedSet := make(map[string]bool, len(matched))
	for _, m := range matched {
		matchedSet[m.VulnID+"\x00"+strings.ToLower(m.PackageName)] = true
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id::text, vuln_id, package_name
		FROM findings
		WHERE asset_id = $1 AND state = 'open'
	`, assetID)
	if err != nil {
		return 0, 0, err
	}
	type openRow struct {
		id, vulnID, pkgName string
	}
	var toCheck []openRow
	for rows.Next() {
		var r openRow
		if err := rows.Scan(&r.id, &r.vulnID, &r.pkgName); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if !matchedSet[r.vulnID+"\x00"+strings.ToLower(r.pkgName)] {
			toCheck = append(toCheck, r)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	var fixedCount, removedCount int
	for _, r := range toCheck {
		if newVer, present := pkgVersions[strings.ToLower(r.pkgName)]; present {
			note := "Updated to non-vulnerable version"
			if newVer != "" {
				note = fmt.Sprintf("Updated to non-vulnerable version (%s)", newVer)
			}
			if _, err := s.pool.Exec(ctx, `
				UPDATE findings
				SET state = 'fixed',
				    installed_version = COALESCE(NULLIF($2, ''), installed_version),
				    resolution_note = $3,
				    resolved_at = NOW(),
				    last_seen_at = NOW()
				WHERE id = $1
			`, r.id, newVer, note); err != nil {
				return fixedCount, removedCount, err
			}
			fixedCount++
		} else {
			if _, err := s.pool.Exec(ctx, `
				UPDATE findings
				SET state = 'removed',
				    resolution_note = 'The package is removed from the server',
				    resolved_at = NOW(),
				    last_seen_at = NOW()
				WHERE id = $1
			`, r.id); err != nil {
				return fixedCount, removedCount, err
			}
			removedCount++
		}
	}
	return fixedCount, removedCount, nil
}

// UpdateFindingState changes a finding's lifecycle state.
func (s *Store) UpdateFindingState(ctx context.Context, id, state string) (models.Finding, error) {
	var f models.Finding
	err := s.pool.QueryRow(ctx, `
		UPDATE findings f
		SET state = $2, last_seen_at = NOW()
		FROM assets a
		WHERE f.id = $1 AND a.id = f.asset_id
		RETURNING f.id::text, f.asset_id::text, a.hostname, a.distro, a.distro_release,
		          f.vuln_id, COALESCE(f.advisory_id::text, ''), f.package_name,
		          f.installed_version, f.fixed_version, f.match_basis, f.confidence,
		          f.risk_score, f.severity, f.is_kev, f.cvss_score, f.epss_score,
		          f.state, f.resolution_note, f.resolved_at, f.summary, f.first_seen_at, f.last_seen_at
	`, id, strings.ToLower(state)).Scan(
		&f.ID, &f.AssetID, &f.Hostname, &f.Distro, &f.DistroRelease,
		&f.VulnID, &f.AdvisoryID, &f.PackageName,
		&f.InstalledVersion, &f.FixedVersion, &f.MatchBasis, &f.Confidence,
		&f.RiskScore, &f.Severity, &f.IsKEV, &f.CVSSScore, &f.EPSSScore,
		&f.State, &f.ResolutionNote, &f.ResolvedAt, &f.Summary, &f.FirstSeenAt, &f.LastSeenAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.Finding{}, ErrNotFound
		}
		return models.Finding{}, err
	}
	return f, nil
}

// CreateNotification inserts a grouped alert or blast-radius notification.
func (s *Store) CreateNotification(ctx context.Context, n models.Notification) (models.Notification, error) {
	if n.Type == "" {
		n.Type = "cve_alert"
	}
	if n.Severity == "" {
		n.Severity = "high"
	}
	var out models.Notification
	err := s.pool.QueryRow(ctx, `
		INSERT INTO notifications (type, severity, title, message, vuln_id, affected_count, acked)
		VALUES ($1, $2, $3, $4, $5, $6, FALSE)
		RETURNING id::text, type, severity, title, message, vuln_id, affected_count, acked, created_at
	`, n.Type, strings.ToLower(n.Severity), n.Title, n.Message, n.VulnID, n.AffectedCount).Scan(
		&out.ID, &out.Type, &out.Severity, &out.Title, &out.Message, &out.VulnID, &out.AffectedCount, &out.Acked, &out.CreatedAt,
	)
	return out, err
}

// ListNotifications returns recent notifications.
func (s *Store) ListNotifications(ctx context.Context, unackedOnly bool) ([]models.Notification, error) {
	query := `
		SELECT id::text, type, severity, title, message, vuln_id, affected_count, acked, created_at
		FROM notifications
	`
	if unackedOnly {
		query += " WHERE acked = FALSE"
	}
	query += " ORDER BY created_at DESC LIMIT 200"

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Notification, 0)
	for rows.Next() {
		var n models.Notification
		if err := rows.Scan(&n.ID, &n.Type, &n.Severity, &n.Title, &n.Message, &n.VulnID, &n.AffectedCount, &n.Acked, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// AckNotification acknowledges a notification by ID.
func (s *Store) AckNotification(ctx context.Context, id string) (models.Notification, error) {
	var n models.Notification
	err := s.pool.QueryRow(ctx, `
		UPDATE notifications SET acked = TRUE WHERE id = $1
		RETURNING id::text, type, severity, title, message, vuln_id, affected_count, acked, created_at
	`, id).Scan(&n.ID, &n.Type, &n.Severity, &n.Title, &n.Message, &n.VulnID, &n.AffectedCount, &n.Acked, &n.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.Notification{}, ErrNotFound
		}
		return models.Notification{}, err
	}
	return n, nil
}

// AppendAudit writes an append-only audit log entry.
func (s *Store) AppendAudit(ctx context.Context, actorType, actorID, action, resourceType, resourceID string, details map[string]any) {
	raw := []byte("{}")
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = b
		}
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_logs (actor_type, actor_id, action, resource_type, resource_id, details)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
	`, actorType, actorID, action, resourceType, resourceID, string(raw))
}

// ListAuditLogs returns recent audit log entries newest first.
func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]models.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, actor_type, actor_id, action, resource_type, resource_id, details, created_at
		FROM audit_logs
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.AuditLog, 0)
	for rows.Next() {
		var l models.AuditLog
		var raw []byte
		if err := rows.Scan(&l.ID, &l.ActorType, &l.ActorID, &l.Action, &l.ResourceType, &l.ResourceID, &raw, &l.CreatedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &l.Details)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CreateCommand queues or records a control-plane command for an asset.
func (s *Store) CreateCommand(ctx context.Context, assetID, cmdType string, payload map[string]any, status string) (models.AgentCommand, error) {
	if status == "" {
		status = "pending"
	}
	raw := []byte("{}")
	if payload != nil {
		if b, err := json.Marshal(payload); err == nil {
			raw = b
		}
	}
	var c models.AgentCommand
	var retRaw []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO agent_commands (asset_id, type, payload, status)
		VALUES ($1, $2, $3::jsonb, $4)
		RETURNING id::text, asset_id::text, type, payload, status, created_at
	`, assetID, cmdType, string(raw), status).Scan(&c.ID, &c.AssetID, &c.Type, &retRaw, &c.Status, &c.CreatedAt)
	if err != nil {
		return models.AgentCommand{}, err
	}
	if len(retRaw) > 0 {
		_ = json.Unmarshal(retRaw, &c.Payload)
	}
	return c, nil
}

// ListPendingCommands retrieves pending commands for an asset.
func (s *Store) ListPendingCommands(ctx context.Context, assetID string) ([]models.AgentCommand, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, asset_id::text, type, payload, status, created_at
		FROM agent_commands
		WHERE asset_id = $1 AND status = 'pending'
		ORDER BY created_at ASC
	`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.AgentCommand, 0)
	for rows.Next() {
		var c models.AgentCommand
		var raw []byte
		if err := rows.Scan(&c.ID, &c.AssetID, &c.Type, &raw, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &c.Payload)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkCommandsDelivered marks queued commands as delivered.
func (s *Store) MarkCommandsDelivered(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE agent_commands SET status = 'delivered' WHERE id = ANY($1::uuid[])
	`, ids)
	return err
}

// GetDashboardSummary computes top-level metrics for the Executive Posture view.
func (s *Store) GetDashboardSummary(ctx context.Context, onlineWS map[string]bool) (DashboardSummary, error) {
	sum := DashboardSummary{
		OSDistribution:    make(map[string]int),
		SeverityBreakdown: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
		RecentAlerts:      make([]models.Notification, 0),
	}

	assets, err := s.ListAssets(ctx)
	if err != nil {
		return sum, err
	}
	sum.TotalAssets = len(assets)
	now := time.Now()
	for _, a := range assets {
		if onlineWS[a.ID] || (a.LastSeenAt != nil && now.Sub(*a.LastSeenAt) < 2*time.Minute) {
			sum.OnlineAssets++
		}
		key := a.Distro
		if key == "" {
			key = a.OSFamily
		}
		if key == "" {
			key = "unknown"
		}
		sum.OSDistribution[key]++
	}

	rows, err := s.pool.Query(ctx, `
		SELECT LOWER(severity), is_kev, COUNT(*)
		FROM findings
		WHERE state = 'open'
		GROUP BY LOWER(severity), is_kev
	`)
	if err != nil {
		return sum, err
	}
	for rows.Next() {
		var sev string
		var isKEV bool
		var cnt int
		if err := rows.Scan(&sev, &isKEV, &cnt); err != nil {
			rows.Close()
			return sum, err
		}
		sum.OpenFindings += cnt
		sum.SeverityBreakdown[sev] += cnt
		if isKEV {
			sum.KEVFindings += cnt
		}
		switch sev {
		case "critical":
			sum.CriticalFindings += cnt
		case "high":
			sum.HighFindings += cnt
		case "medium":
			sum.MediumFindings += cnt
		default:
			sum.LowFindings += cnt
		}
	}
	rows.Close()

	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM advisories`).Scan(&sum.TotalAdvisories)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM notifications WHERE acked = FALSE`).Scan(&sum.UnackedAlerts)

	alerts, err := s.ListNotifications(ctx, false)
	if err == nil {
		if len(alerts) > 10 {
			alerts = alerts[:10]
		}
		sum.RecentAlerts = alerts
	}
	return sum, nil
}
