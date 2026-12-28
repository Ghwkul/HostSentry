package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/patchguard/patchguard/internal/models"
)

// --- Enrollment Token CIDR Allow-List ---

func (s *Store) SetTokenAllowedCIDRs(ctx context.Context, tokenID string, cidrs []string) error {
	if _, err := uuid.Parse(tokenID); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `UPDATE enrollment_tokens SET allowed_cidrs = $2 WHERE id = $1`, tokenID, cidrs)
	return err
}

func (s *Store) CheckTokenCIDRAllowed(ctx context.Context, rawToken, remoteIP string) (bool, error) {
	var cidrs []string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(allowed_cidrs, '{}') FROM enrollment_tokens WHERE token = $1`, rawToken).Scan(&cidrs)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		return false, err
	}
	if len(cidrs) == 0 {
		return true, nil
	}
	ip := net.ParseIP(strings.TrimSpace(remoteIP))
	if ip == nil {
		return false, nil
	}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			if ipNet.Contains(ip) {
				return true, nil
			}
			continue
		}
		if exact := net.ParseIP(c); exact != nil && exact.Equal(ip) {
			return true, nil
		}
	}
	return false, nil
}

// --- Agentless Scan Credentials ---

func (s *Store) CreateScanCredential(ctx context.Context, name, protocol, username, secretEnc, keyEnc, passEnc string, port int, hostKeyFP string, tofu bool, createdBy string) (models.ScanCredential, error) {
	if port <= 0 {
		switch strings.ToLower(protocol) {
		case "winrm":
			port = 5986
		case "snmpv3":
			port = 161
		default:
			port = 22
		}
	}
	var c models.ScanCredential
	var sLen, kLen int
	err := s.pool.QueryRow(ctx, `
		INSERT INTO scan_credentials (name, protocol, username, secret_enc, private_key_enc, passphrase_enc, port, host_key_fp, tofu_enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id::text, name, protocol, username, port, host_key_fp, tofu_enabled,
		          LENGTH(secret_enc), LENGTH(private_key_enc), created_by, created_at, updated_at
	`, strings.TrimSpace(name), strings.ToLower(protocol), strings.TrimSpace(username), secretEnc, keyEnc, passEnc, port, strings.TrimSpace(hostKeyFP), tofu, createdBy).Scan(
		&c.ID, &c.Name, &c.Protocol, &c.Username, &c.Port, &c.HostKeyFP, &c.TOFUEnabled,
		&sLen, &kLen, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	c.HasSecret = sLen > 0
	c.HasPrivateKey = kLen > 0
	return c, err
}

func (s *Store) ListScanCredentials(ctx context.Context) ([]models.ScanCredential, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, protocol, username, port, host_key_fp, tofu_enabled,
		       LENGTH(secret_enc), LENGTH(private_key_enc), created_by, created_at, updated_at
		FROM scan_credentials
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.ScanCredential, 0)
	for rows.Next() {
		var c models.ScanCredential
		var sLen, kLen int
		if err := rows.Scan(&c.ID, &c.Name, &c.Protocol, &c.Username, &c.Port, &c.HostKeyFP, &c.TOFUEnabled, &sLen, &kLen, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.HasSecret = sLen > 0
		c.HasPrivateKey = kLen > 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetScanCredentialEncrypted(ctx context.Context, id string) (models.ScanCredential, string, string, string, error) {
	if _, err := uuid.Parse(id); err != nil {
		return models.ScanCredential{}, "", "", "", ErrNotFound
	}
	var c models.ScanCredential
	var secEnc, keyEnc, passEnc string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, name, protocol, username, port, host_key_fp, tofu_enabled,
		       secret_enc, private_key_enc, passphrase_enc, created_by, created_at, updated_at
		FROM scan_credentials WHERE id = $1
	`, id).Scan(
		&c.ID, &c.Name, &c.Protocol, &c.Username, &c.Port, &c.HostKeyFP, &c.TOFUEnabled,
		&secEnc, &keyEnc, &passEnc, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.ScanCredential{}, "", "", "", ErrNotFound
		}
		return models.ScanCredential{}, "", "", "", err
	}
	c.HasSecret = secEnc != ""
	c.HasPrivateKey = keyEnc != ""
	return c, secEnc, keyEnc, passEnc, nil
}

func (s *Store) UpdateCredentialHostKey(ctx context.Context, id, fp string) error {
	_, err := s.pool.Exec(ctx, `UPDATE scan_credentials SET host_key_fp = $2, updated_at = NOW() WHERE id = $1 AND host_key_fp = ''`, id, fp)
	return err
}

func (s *Store) DeleteScanCredential(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM scan_credentials WHERE id = $1`, id)
	return err
}

// --- Agentless Scan Targets & Runs ---

func (s *Store) CreateScanTarget(ctx context.Context, name, protocol string, port int, targets []string, credID, cron string) (models.ScanTarget, error) {
	if port <= 0 {
		switch strings.ToLower(protocol) {
		case "winrm":
			port = 5986
		case "snmpv3":
			port = 161
		default:
			port = 22
		}
	}
	var credPtr any
	if _, err := uuid.Parse(credID); err == nil {
		credPtr = credID
	}
	var t models.ScanTarget
	err := s.pool.QueryRow(ctx, `
		INSERT INTO scan_targets (name, targets, protocol, port, credential_id, schedule_cron)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, name, targets, protocol, port, COALESCE(credential_id::text, ''), schedule_cron, enabled, last_run_at, last_status, created_at
	`, strings.TrimSpace(name), targets, strings.ToLower(protocol), port, credPtr, strings.TrimSpace(cron)).Scan(
		&t.ID, &t.Name, &t.Targets, &t.Protocol, &t.Port, &t.CredentialID, &t.ScheduleCron, &t.Enabled, &t.LastRunAt, &t.LastStatus, &t.CreatedAt,
	)
	return t, err
}

func (s *Store) ListScanTargets(ctx context.Context) ([]models.ScanTarget, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.id::text, t.name, t.targets, t.protocol, t.port, COALESCE(t.credential_id::text, ''),
		       COALESCE(c.name, ''), t.schedule_cron, t.enabled, t.last_run_at, t.last_status, t.created_at
		FROM scan_targets t
		LEFT JOIN scan_credentials c ON c.id = t.credential_id
		ORDER BY t.created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.ScanTarget, 0)
	for rows.Next() {
		var t models.ScanTarget
		if err := rows.Scan(&t.ID, &t.Name, &t.Targets, &t.Protocol, &t.Port, &t.CredentialID, &t.CredentialName, &t.ScheduleCron, &t.Enabled, &t.LastRunAt, &t.LastStatus, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetScanTarget(ctx context.Context, id string) (models.ScanTarget, error) {
	if _, err := uuid.Parse(id); err != nil {
		return models.ScanTarget{}, ErrNotFound
	}
	var t models.ScanTarget
	err := s.pool.QueryRow(ctx, `
		SELECT t.id::text, t.name, t.targets, t.protocol, t.port, COALESCE(t.credential_id::text, ''),
		       COALESCE(c.name, ''), t.schedule_cron, t.enabled, t.last_run_at, t.last_status, t.created_at
		FROM scan_targets t
		LEFT JOIN scan_credentials c ON c.id = t.credential_id
		WHERE t.id = $1
	`, id).Scan(&t.ID, &t.Name, &t.Targets, &t.Protocol, &t.Port, &t.CredentialID, &t.CredentialName, &t.ScheduleCron, &t.Enabled, &t.LastRunAt, &t.LastStatus, &t.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.ScanTarget{}, ErrNotFound
		}
		return models.ScanTarget{}, err
	}
	return t, nil
}

func (s *Store) DeleteScanTarget(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM scan_targets WHERE id = $1`, id)
	return err
}

func (s *Store) CreateScanRun(ctx context.Context, targetID string) (models.ScanRun, error) {
	var r models.ScanRun
	err := s.pool.QueryRow(ctx, `
		INSERT INTO scan_runs (target_id, status) VALUES ($1, 'running')
		RETURNING id::text, target_id::text, status, hosts_scanned, items_ingested, findings_matched, error_summary, started_at
	`, targetID).Scan(&r.ID, &r.TargetID, &r.Status, &r.HostsScanned, &r.ItemsIngested, &r.FindingsMatched, &r.ErrorSummary, &r.StartedAt)
	r.LogLines = []string{}
	return r, err
}

func (s *Store) FinishScanRun(ctx context.Context, runID, targetID, status string, hosts, items, matched int, errSum string, logs []string) error {
	b, _ := json.Marshal(logs)
	_, err := s.pool.Exec(ctx, `
		UPDATE scan_runs
		SET status = $2, hosts_scanned = $3, items_ingested = $4, findings_matched = $5,
		    error_summary = $6, log_lines = $7::jsonb, finished_at = NOW()
		WHERE id = $1
	`, runID, status, hosts, items, matched, errSum, string(b))
	if err != nil {
		return err
	}
	_, _ = s.pool.Exec(ctx, `UPDATE scan_targets SET last_run_at = NOW(), last_status = $2 WHERE id = $1`, targetID, status)
	return nil
}

func (s *Store) ListScanRuns(ctx context.Context, limit int) ([]models.ScanRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.target_id::text, COALESCE(t.name, ''), r.status,
		       r.hosts_scanned, r.items_ingested, r.findings_matched, r.error_summary,
		       r.log_lines, r.started_at, r.finished_at
		FROM scan_runs r
		LEFT JOIN scan_targets t ON t.id = r.target_id
		ORDER BY r.started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.ScanRun, 0)
	for rows.Next() {
		var r models.ScanRun
		var rawLogs []byte
		if err := rows.Scan(&r.ID, &r.TargetID, &r.TargetName, &r.Status, &r.HostsScanned, &r.ItemsIngested, &r.FindingsMatched, &r.ErrorSummary, &rawLogs, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawLogs, &r.LogLines)
		if r.LogLines == nil {
			r.LogLines = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertAgentlessAsset registers or updates an agentless asset unless a real Go agent already manages that host/IP.
func (s *Store) UpsertAgentlessAsset(ctx context.Context, ctxInfo models.AssetContext, pendingReboot bool) (models.Asset, bool, error) {
	// Deterministic reconciliation: if an active agent-managed asset already matches hostname or IP, skip overwriting it.
	var existingAgentID string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text FROM assets
		WHERE agent_id NOT LIKE 'agentless-%'
		  AND (LOWER(hostname) = LOWER($1) OR ip_addrs && $2::text[])
		LIMIT 1
	`, ctxInfo.Hostname, ctxInfo.IPAddrs).Scan(&existingAgentID)
	if err == nil && existingAgentID != "" {
		a, gerr := s.GetAssetByID(ctx, existingAgentID)
		return a, true, gerr
	}

	agentID := ctxInfo.Fingerprint
	if agentID == "" {
		agentID = "agentless:" + ctxInfo.Hostname
	}
	var a models.Asset
	err = s.pool.QueryRow(ctx, `
		INSERT INTO assets (
			agent_id, hostname, fqdn, os_family, distro, distro_release, kernel_version, arch,
			ip_addrs, env, status, agent_version, last_seen_at, fingerprint, pending_reboot
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'prod', 'active', $10, NOW(), $1, $11)
		ON CONFLICT (agent_id) DO UPDATE SET
			hostname       = EXCLUDED.hostname,
			fqdn           = EXCLUDED.fqdn,
			os_family      = EXCLUDED.os_family,
			distro         = EXCLUDED.distro,
			distro_release = EXCLUDED.distro_release,
			kernel_version = EXCLUDED.kernel_version,
			arch           = EXCLUDED.arch,
			ip_addrs       = EXCLUDED.ip_addrs,
			agent_version  = EXCLUDED.agent_version,
			last_seen_at   = NOW(),
			pending_reboot = EXCLUDED.pending_reboot
		RETURNING id::text, tenant_id, agent_id, hostname, fqdn, os_family, distro, distro_release,
		          os_build_ubr, kernel_version, arch, ip_addrs, env, criticality, internet_exposed,
		          status, agent_version, last_seen_at, fingerprint, created_at, pending_reboot
	`, agentID, ctxInfo.Hostname, ctxInfo.FQDN, ctxInfo.OSFamily, ctxInfo.Distro, ctxInfo.DistroRelease,
		ctxInfo.KernelVersion, ctxInfo.Arch, ctxInfo.IPAddrs, ctxInfo.AgentVersion, pendingReboot).Scan(
		&a.ID, &a.TenantID, &a.AgentID, &a.Hostname, &a.FQDN, &a.OSFamily, &a.Distro, &a.DistroRelease,
		&a.OSBuildUBR, &a.KernelVersion, &a.Arch, &a.IPAddrs, &a.Env, &a.Criticality, &a.InternetExposed,
		&a.Status, &a.AgentVersion, &a.LastSeenAt, &a.Fingerprint, &a.CreatedAt, &a.PendingReboot,
	)
	return a, false, err
}

// --- Compliance Exceptions ---

func (s *Store) ListPolicyExceptions(ctx context.Context) ([]models.PolicyException, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.id::text, e.asset_id::text, COALESCE(a.hostname, ''), e.check_id, e.reason,
		       e.requested_by, e.approved_by, e.expires_at, e.created_at
		FROM policy_exceptions e
		LEFT JOIN assets a ON a.id = e.asset_id
		ORDER BY e.expires_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.PolicyException, 0)
	for rows.Next() {
		var e models.PolicyException
		if err := rows.Scan(&e.ID, &e.AssetID, &e.Hostname, &e.CheckID, &e.Reason, &e.RequestedBy, &e.ApprovedBy, &e.ExpiresAt, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpsertPolicyException(ctx context.Context, assetID, checkID, reason, requestedBy, approvedBy string, days int) (models.PolicyException, error) {
	if days <= 0 || days > 90 {
		days = 30
	}
	exp := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	var e models.PolicyException
	err := s.pool.QueryRow(ctx, `
		INSERT INTO policy_exceptions (asset_id, check_id, reason, requested_by, approved_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (asset_id, check_id) DO UPDATE SET
			reason = EXCLUDED.reason, requested_by = EXCLUDED.requested_by, approved_by = EXCLUDED.approved_by, expires_at = EXCLUDED.expires_at
		RETURNING id::text, asset_id::text, check_id, reason, requested_by, approved_by, expires_at, created_at
	`, assetID, checkID, reason, requestedBy, approvedBy, exp).Scan(
		&e.ID, &e.AssetID, &e.CheckID, &e.Reason, &e.RequestedBy, &e.ApprovedBy, &e.ExpiresAt, &e.CreatedAt,
	)
	return e, err
}

func (s *Store) DeletePolicyException(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM policy_exceptions WHERE id = $1`, id)
	return err
}

// --- Dynamic Host Labels & Repositories ---

func (s *Store) ListHostLabels(ctx context.Context) ([]models.HostLabel, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, color, description, rule_field, rule_op, rule_value, created_at
		FROM host_labels ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := make([]models.HostLabel, 0)
	for rows.Next() {
		var l models.HostLabel
		if err := rows.Scan(&l.ID, &l.Name, &l.Color, &l.Description, &l.RuleField, &l.RuleOp, &l.RuleValue, &l.CreatedAt); err != nil {
			return nil, err
		}
		labels = append(labels, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	assets, _ := s.ListAssets(ctx)
	for i := range labels {
		for _, a := range assets {
			if matchLabelRule(a, labels[i]) {
				labels[i].MemberCount++
			}
		}
	}
	return labels, nil
}

func matchLabelRule(a models.Asset, l models.HostLabel) bool {
	val := strings.ToLower(strings.TrimSpace(l.RuleValue))
	switch l.RuleField {
	case "os_family":
		return strings.ToLower(a.OSFamily) == val
	case "distro":
		if l.RuleOp == "contains" {
			return strings.Contains(strings.ToLower(a.Distro), val)
		}
		return strings.ToLower(a.Distro) == val
	case "env":
		return strings.ToLower(a.Env) == val
	case "internet_exposed":
		return fmt.Sprintf("%v", a.InternetExposed) == val
	case "critical_findings":
		return a.CriticalFindings > 0
	default:
		return false
	}
}

func (s *Store) CreateHostLabel(ctx context.Context, name, color, desc, field, op, value string) (models.HostLabel, error) {
	if color == "" {
		color = "#06b6d4"
	}
	if op == "" {
		op = "eq"
	}
	var l models.HostLabel
	err := s.pool.QueryRow(ctx, `
		INSERT INTO host_labels (name, color, description, rule_field, rule_op, rule_value)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, name, color, description, rule_field, rule_op, rule_value, created_at
	`, strings.TrimSpace(name), color, desc, field, op, value).Scan(
		&l.ID, &l.Name, &l.Color, &l.Description, &l.RuleField, &l.RuleOp, &l.RuleValue, &l.CreatedAt,
	)
	return l, err
}

func (s *Store) DeleteHostLabel(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM host_labels WHERE id = $1`, id)
	return err
}

func (s *Store) ListRepositories(ctx context.Context) ([]models.RepositorySummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(i.ecosystem, ''), i.collector_scope) AS eco,
		       COALESCE(NULLIF(i.metadata->>'repo', ''), NULLIF(a.distro || ' ' || a.distro_release, ''), i.collector_scope) AS src,
		       COUNT(DISTINCT a.id) AS host_count,
		       ARRAY_AGG(DISTINCT a.hostname) AS hosts,
		       COUNT(*) AS item_count
		FROM inventory_items_current i
		JOIN assets a ON a.id = i.asset_id
		WHERE i.collector_scope IN ('os_pkg', 'hotfixes', 'app_deps', 'sbom')
		GROUP BY eco, src
		ORDER BY item_count DESC
		LIMIT 100
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.RepositorySummary, 0)
	for rows.Next() {
		var r models.RepositorySummary
		if err := rows.Scan(&r.Ecosystem, &r.Source, &r.HostCount, &r.Hosts, &r.ItemCount); err != nil {
			return nil, err
		}
		r.HealthNote = "Active"
		if strings.Contains(strings.ToLower(r.Source), "ubuntu 18.04") || strings.Contains(strings.ToLower(r.Source), "centos 7") {
			r.HealthNote = "ESM / End-of-Life Warning"
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Declarative Patch Campaigns ---

func (s *Store) CreatePatchCampaign(ctx context.Context, name, mode, ringStrategy string, onlyWithCVEs bool, createdBy string, assetIDs []string) (models.PatchCampaign, error) {
	if mode != "apply" {
		mode = "dry_run"
	}
	if ringStrategy == "" {
		ringStrategy = "canary_first"
	}
	status := "draft"
	if mode == "apply" {
		status = "pending_approval"
	}

	var c models.PatchCampaign
	err := s.pool.QueryRow(ctx, `
		INSERT INTO patch_campaigns (name, mode, status, ring_strategy, only_with_cves, created_by)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, name, mode, status, ring_strategy, only_with_cves, created_by, approved_by, approved_at, started_at, finished_at, summary, created_at
	`, strings.TrimSpace(name), mode, status, ringStrategy, onlyWithCVEs, createdBy).Scan(
		&c.ID, &c.Name, &c.Mode, &c.Status, &c.RingStrategy, &c.OnlyWithCVEs, &c.CreatedBy, &c.ApprovedBy, &c.ApprovedAt, &c.StartedAt, &c.FinishedAt, &c.Summary, &c.CreatedAt,
	)
	if err != nil {
		return c, err
	}

	// Build allowlisted package upgrade tasks from open CVE findings that have a fixed_version.
	rows, err := s.pool.Query(ctx, `
		SELECT f.asset_id::text, a.hostname, f.package_name,
		       MAX(f.installed_version) AS cur_ver,
		       MAX(f.fixed_version) AS target_ver,
		       ARRAY_AGG(DISTINCT f.vuln_id) AS vulns
		FROM findings f
		JOIN assets a ON a.id = f.asset_id
		WHERE f.state = 'open' AND f.fixed_version <> ''
		  AND ($1::text[] = '{}'::text[] OR f.asset_id::text = ANY($1::text[]))
		GROUP BY f.asset_id, a.hostname, f.package_name
		ORDER BY a.hostname ASC, f.package_name ASC
		LIMIT 200
	`, assetIDs)
	if err != nil {
		return c, err
	}
	defer rows.Close()

	idx := 0
	for rows.Next() {
		var aid, hn, pkg, cur, tgt string
		var vulns []string
		if err := rows.Scan(&aid, &hn, &pkg, &cur, &tgt, &vulns); err != nil {
			continue
		}
		ring := 1
		if ringStrategy == "canary_first" && idx > 0 {
			ring = 2
		}
		idx++
		taskStatus := "queued"
		if mode == "dry_run" {
			taskStatus = "dry_run_ok"
		}
		_, _ = s.pool.Exec(ctx, `
			INSERT INTO patch_campaign_tasks (campaign_id, asset_id, hostname, ring, package_name, current_version, target_version, vuln_ids, status, output_log)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		`, c.ID, aid, hn, ring, pkg, cur, tgt, vulns, taskStatus,
			fmt.Sprintf("Planned upgrade %s: %s -> %s (%s)", pkg, cur, tgt, strings.Join(vulns, ", ")))
	}
	c.TotalTasks = idx
	return c, nil
}

func (s *Store) ListPatchCampaigns(ctx context.Context) ([]models.PatchCampaign, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.id::text, c.name, c.mode, c.status, c.ring_strategy, c.only_with_cves,
		       c.created_by, c.approved_by, c.approved_at, c.started_at, c.finished_at, c.summary, c.created_at,
		       COUNT(t.id) AS total_tasks,
		       COUNT(t.id) FILTER (WHERE t.status IN ('patched', 'already_fixed', 'dry_run_ok')) AS patched_tasks,
		       COUNT(t.id) FILTER (WHERE t.status = 'failed') AS failed_tasks
		FROM patch_campaigns c
		LEFT JOIN patch_campaign_tasks t ON t.campaign_id = c.id
		GROUP BY c.id
		ORDER BY c.created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.PatchCampaign, 0)
	for rows.Next() {
		var c models.PatchCampaign
		if err := rows.Scan(&c.ID, &c.Name, &c.Mode, &c.Status, &c.RingStrategy, &c.OnlyWithCVEs,
			&c.CreatedBy, &c.ApprovedBy, &c.ApprovedAt, &c.StartedAt, &c.FinishedAt, &c.Summary, &c.CreatedAt,
			&c.TotalTasks, &c.PatchedTasks, &c.FailedTasks); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetPatchCampaign(ctx context.Context, id string) (models.PatchCampaign, error) {
	if _, err := uuid.Parse(id); err != nil {
		return models.PatchCampaign{}, ErrNotFound
	}
	var c models.PatchCampaign
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, name, mode, status, ring_strategy, only_with_cves,
		       created_by, approved_by, approved_at, started_at, finished_at, summary, created_at
		FROM patch_campaigns WHERE id = $1
	`, id).Scan(&c.ID, &c.Name, &c.Mode, &c.Status, &c.RingStrategy, &c.OnlyWithCVEs,
		&c.CreatedBy, &c.ApprovedBy, &c.ApprovedAt, &c.StartedAt, &c.FinishedAt, &c.Summary, &c.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.PatchCampaign{}, ErrNotFound
		}
		return models.PatchCampaign{}, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id::text, campaign_id::text, asset_id::text, hostname, ring, package_name,
		       current_version, target_version, vuln_ids, status, output_log, updated_at
		FROM patch_campaign_tasks
		WHERE campaign_id = $1
		ORDER BY ring ASC, hostname ASC, package_name ASC
	`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var t models.PatchCampaignTask
			if err := rows.Scan(&t.ID, &t.CampaignID, &t.AssetID, &t.Hostname, &t.Ring, &t.PackageName,
				&t.CurrentVersion, &t.TargetVersion, &t.VulnIDs, &t.Status, &t.OutputLog, &t.UpdatedAt); err == nil {
				c.Tasks = append(c.Tasks, t)
				c.TotalTasks++
				if t.Status == "patched" || t.Status == "already_fixed" || t.Status == "dry_run_ok" {
					c.PatchedTasks++
				} else if t.Status == "failed" {
					c.FailedTasks++
				}
			}
		}
	}
	return c, nil
}

func (s *Store) ApprovePatchCampaign(ctx context.Context, id, approver string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE patch_campaigns
		SET mode = 'apply', status = 'approved', approved_by = $2, approved_at = NOW()
		WHERE id = $1
	`, id, approver)
	return err
}

func (s *Store) UpdatePatchCampaignStatus(ctx context.Context, id, status, summary string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	if status == "running" {
		_, err := s.pool.Exec(ctx, `UPDATE patch_campaigns SET status = $2, summary = COALESCE(NULLIF($3, ''), summary), started_at = COALESCE(started_at, NOW()) WHERE id = $1`, id, status, summary)
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE patch_campaigns SET status = $2, summary = COALESCE(NULLIF($3, ''), summary), finished_at = NOW() WHERE id = $1`, id, status, summary)
	return err
}

func (s *Store) UpdatePatchTaskStatus(ctx context.Context, taskID, status, outputLog string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE patch_campaign_tasks SET status = $2, output_log = $3, updated_at = NOW() WHERE id = $1
	`, taskID, status, outputLog)
	return err
}
