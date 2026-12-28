package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/patchguard/patchguard/internal/auth"
	"github.com/patchguard/patchguard/internal/models"
)

// --- Users & Sessions ---

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, email, fullName, passwordHash, role string) (models.User, error) {
	var u models.User
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (username, email, full_name, password_hash, role, status)
		VALUES ($1, $2, $3, $4, $5, 'active')
		RETURNING id::text, username, email, full_name, role, status, last_login_at, created_at, updated_at
	`, strings.TrimSpace(username), strings.TrimSpace(email), strings.TrimSpace(fullName), passwordHash, strings.ToLower(role)).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err == nil {
		u.Permissions = auth.PermissionsForRole(u.Role)
	}
	return u, err
}

func (s *Store) GetUserByUsernameWithHash(ctx context.Context, username string) (models.User, string, error) {
	var u models.User
	var pwHash string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, username, email, full_name, password_hash, role, status, last_login_at, created_at, updated_at
		FROM users
		WHERE LOWER(username) = LOWER($1)
	`, strings.TrimSpace(username)).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &pwHash, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.User{}, "", ErrNotFound
		}
		return models.User{}, "", err
	}
	u.Permissions = auth.PermissionsForRole(u.Role)
	return u, pwHash, nil
}

func (s *Store) GetUserByIDWithHash(ctx context.Context, id string) (models.User, string, error) {
	if _, err := uuid.Parse(id); err != nil {
		return models.User{}, "", ErrNotFound
	}
	var u models.User
	var pwHash string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, username, email, full_name, password_hash, role, status, last_login_at, created_at, updated_at
		FROM users WHERE id = $1
	`, id).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &pwHash, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.User{}, "", ErrNotFound
		}
		return models.User{}, "", err
	}
	u.Permissions = auth.PermissionsForRole(u.Role)
	return u, pwHash, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]models.User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, username, email, full_name, role, status, last_login_at, created_at, updated_at
		FROM users
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.User, 0)
	for rows.Next() {
		var u models.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.FullName, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.Permissions = auth.PermissionsForRole(u.Role)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, id, email, fullName, role, status string) (models.User, error) {
	if _, err := uuid.Parse(id); err != nil {
		return models.User{}, ErrNotFound
	}
	var u models.User
	err := s.pool.QueryRow(ctx, `
		UPDATE users SET
			email      = CASE WHEN $2 <> '' THEN $2 ELSE email END,
			full_name  = CASE WHEN $3 <> '' THEN $3 ELSE full_name END,
			role       = CASE WHEN $4 <> '' THEN $4 ELSE role END,
			status     = CASE WHEN $5 <> '' THEN $5 ELSE status END,
			updated_at = NOW()
		WHERE id = $1
		RETURNING id::text, username, email, full_name, role, status, last_login_at, created_at, updated_at
	`, id, strings.TrimSpace(email), strings.TrimSpace(fullName), strings.ToLower(role), strings.ToLower(status)).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.User{}, ErrNotFound
		}
		return models.User{}, err
	}
	if strings.EqualFold(u.Status, "disabled") {
		_, _ = s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, id)
	}
	u.Permissions = auth.PermissionsForRole(u.Role)
	return u, nil
}

func (s *Store) UpdateUserPassword(ctx context.Context, id, passwordHash string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ct, err := s.pool.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, id, passwordHash)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	_, _ = s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, id)
	return nil
}

func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&n)
	return n, err
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ct, err := s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TouchUserLogin(ctx context.Context, id string) {
	_, _ = s.pool.Exec(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1`, id)
}

func (s *Store) CreateSession(ctx context.Context, userID, tokenHash, ip, ua string, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO user_sessions (user_id, token_hash, ip_addr, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5)
	`, userID, tokenHash, ip, ua, time.Now().UTC().Add(ttl))
	return err
}

func (s *Store) GetUserBySessionHash(ctx context.Context, tokenHash string) (models.User, error) {
	var u models.User
	err := s.pool.QueryRow(ctx, `
		SELECT u.id::text, u.username, u.email, u.full_name, u.role, u.status, u.last_login_at, u.created_at, u.updated_at
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'active'
	`, tokenHash).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.User{}, ErrInvalidToken
		}
		return models.User{}, err
	}
	u.Permissions = auth.PermissionsForRole(u.Role)
	return u, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE token_hash = $1`, tokenHash)
}

// --- SMTP Settings ---

func (s *Store) GetSMTPSettings(ctx context.Context) (models.SMTPSettings, string, error) {
	var cfg models.SMTPSettings
	var enc string
	err := s.pool.QueryRow(ctx, `
		SELECT enabled, host, port, tls_mode, username, password_enc, from_address, from_name,
		       default_recipients, cooldown_minutes, digest_enabled, updated_at
		FROM smtp_settings WHERE id = 'default'
	`).Scan(
		&cfg.Enabled, &cfg.Host, &cfg.Port, &cfg.TLSMode, &cfg.Username, &enc,
		&cfg.FromAddress, &cfg.FromName, &cfg.DefaultRecipients, &cfg.CooldownMinutes, &cfg.DigestEnabled, &cfg.UpdatedAt,
	)
	if err != nil {
		return cfg, "", err
	}
	cfg.PasswordSet = enc != ""
	if cfg.DefaultRecipients == nil {
		cfg.DefaultRecipients = []string{}
	}
	return cfg, enc, nil
}

func (s *Store) SaveSMTPSettings(ctx context.Context, cfg models.SMTPSettings, passwordEnc string, keepExistingPassword bool) (models.SMTPSettings, error) {
	if cfg.Port <= 0 {
		cfg.Port = 587
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = "starttls"
	}
	if cfg.DefaultRecipients == nil {
		cfg.DefaultRecipients = []string{}
	}
	if cfg.CooldownMinutes < 0 {
		cfg.CooldownMinutes = 30
	}
	var out models.SMTPSettings
	var enc string
	if keepExistingPassword {
		err := s.pool.QueryRow(ctx, `
			UPDATE smtp_settings SET
				enabled = $1, host = $2, port = $3, tls_mode = $4, username = $5,
				from_address = $6, from_name = $7, default_recipients = $8,
				cooldown_minutes = $9, digest_enabled = $10, updated_at = NOW()
			WHERE id = 'default'
			RETURNING enabled, host, port, tls_mode, username, password_enc, from_address, from_name,
			          default_recipients, cooldown_minutes, digest_enabled, updated_at
		`, cfg.Enabled, cfg.Host, cfg.Port, cfg.TLSMode, cfg.Username,
			cfg.FromAddress, cfg.FromName, cfg.DefaultRecipients, cfg.CooldownMinutes, cfg.DigestEnabled).Scan(
			&out.Enabled, &out.Host, &out.Port, &out.TLSMode, &out.Username, &enc,
			&out.FromAddress, &out.FromName, &out.DefaultRecipients, &out.CooldownMinutes, &out.DigestEnabled, &out.UpdatedAt,
		)
		if err != nil {
			return out, err
		}
	} else {
		err := s.pool.QueryRow(ctx, `
			UPDATE smtp_settings SET
				enabled = $1, host = $2, port = $3, tls_mode = $4, username = $5, password_enc = $6,
				from_address = $7, from_name = $8, default_recipients = $9,
				cooldown_minutes = $10, digest_enabled = $11, updated_at = NOW()
			WHERE id = 'default'
			RETURNING enabled, host, port, tls_mode, username, password_enc, from_address, from_name,
			          default_recipients, cooldown_minutes, digest_enabled, updated_at
		`, cfg.Enabled, cfg.Host, cfg.Port, cfg.TLSMode, cfg.Username, passwordEnc,
			cfg.FromAddress, cfg.FromName, cfg.DefaultRecipients, cfg.CooldownMinutes, cfg.DigestEnabled).Scan(
			&out.Enabled, &out.Host, &out.Port, &out.TLSMode, &out.Username, &enc,
			&out.FromAddress, &out.FromName, &out.DefaultRecipients, &out.CooldownMinutes, &out.DigestEnabled, &out.UpdatedAt,
		)
		if err != nil {
			return out, err
		}
	}
	out.PasswordSet = enc != ""
	if out.DefaultRecipients == nil {
		out.DefaultRecipients = []string{}
	}
	return out, nil
}

// --- Alert Rules & Deliveries ---

func (s *Store) ListAlertRules(ctx context.Context) ([]models.AlertRule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, channel, target, events, min_severity, enabled, created_at
		FROM alert_rules ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.AlertRule, 0)
	for rows.Next() {
		var r models.AlertRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Channel, &r.Target, &r.Events, &r.MinSeverity, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		if r.Events == nil {
			r.Events = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateAlertRule(ctx context.Context, r models.AlertRule) (models.AlertRule, error) {
	if r.Events == nil {
		r.Events = []string{}
	}
	if r.MinSeverity == "" {
		r.MinSeverity = "high"
	}
	var out models.AlertRule
	err := s.pool.QueryRow(ctx, `
		INSERT INTO alert_rules (name, channel, target, events, min_severity, enabled)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, name, channel, target, events, min_severity, enabled, created_at
	`, r.Name, strings.ToLower(r.Channel), r.Target, r.Events, strings.ToLower(r.MinSeverity), r.Enabled).Scan(
		&out.ID, &out.Name, &out.Channel, &out.Target, &out.Events, &out.MinSeverity, &out.Enabled, &out.CreatedAt,
	)
	return out, err
}

func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ct, err := s.pool.Exec(ctx, `DELETE FROM alert_rules WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordDelivery(ctx context.Context, d models.NotificationDelivery) {
	var ruleID *string
	if d.RuleID != "" {
		if _, err := uuid.Parse(d.RuleID); err == nil {
			cp := d.RuleID
			ruleID = &cp
		}
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO notification_deliveries (rule_id, channel, target, event_type, subject, status, error_msg, attempts)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, ruleID, d.Channel, d.Target, d.EventType, d.Subject, d.Status, d.ErrorMsg, maxInt(1, d.Attempts))
}

func (s *Store) ListDeliveries(ctx context.Context, limit int) ([]models.NotificationDelivery, error) {
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, COALESCE(rule_id::text, ''), channel, target, event_type, subject, status, error_msg, attempts, created_at
		FROM notification_deliveries ORDER BY created_at DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.NotificationDelivery, 0)
	for rows.Next() {
		var d models.NotificationDelivery
		if err := rows.Scan(&d.ID, &d.RuleID, &d.Channel, &d.Target, &d.EventType, &d.Subject, &d.Status, &d.ErrorMsg, &d.Attempts, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// --- Branding CMS ---

func (s *Store) GetBranding(ctx context.Context) (models.BrandingSettings, error) {
	var b models.BrandingSettings
	err := s.pool.QueryRow(ctx, `
		SELECT company_name, product_name, report_title, report_footer, logo_data_url, primary_color, updated_at
		FROM branding_settings WHERE id = 'default'
	`).Scan(&b.CompanyName, &b.ProductName, &b.ReportTitle, &b.ReportFooter, &b.LogoDataURL, &b.PrimaryColor, &b.UpdatedAt)
	return b, err
}

func (s *Store) SaveBranding(ctx context.Context, b models.BrandingSettings) (models.BrandingSettings, error) {
	var out models.BrandingSettings
	err := s.pool.QueryRow(ctx, `
		UPDATE branding_settings SET
			company_name = $1, product_name = $2, report_title = $3,
			report_footer = $4, logo_data_url = $5, primary_color = $6, updated_at = NOW()
		WHERE id = 'default'
		RETURNING company_name, product_name, report_title, report_footer, logo_data_url, primary_color, updated_at
	`, b.CompanyName, b.ProductName, b.ReportTitle, b.ReportFooter, b.LogoDataURL, b.PrimaryColor).Scan(
		&out.CompanyName, &out.ProductName, &out.ReportTitle, &out.ReportFooter, &out.LogoDataURL, &out.PrimaryColor, &out.UpdatedAt,
	)
	return out, err
}

// --- CVE Watchlist with Honest Waiting States ---

func (s *Store) AddWatchlistItem(ctx context.Context, vulnID, label, notes, createdBy string) (models.WatchlistItem, error) {
	vulnID = strings.ToUpper(strings.TrimSpace(vulnID))
	var w models.WatchlistItem
	err := s.pool.QueryRow(ctx, `
		INSERT INTO cve_watchlist (vuln_id, label, notes, created_by)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (vuln_id) DO UPDATE SET label = EXCLUDED.label, notes = EXCLUDED.notes
		RETURNING id::text, vuln_id, label, notes, created_by, created_at
	`, vulnID, label, notes, createdBy).Scan(&w.ID, &w.VulnID, &w.Label, &w.Notes, &w.CreatedBy, &w.CreatedAt)
	return w, err
}

func (s *Store) DeleteWatchlistItem(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ct, err := s.pool.Exec(ctx, `DELETE FROM cve_watchlist WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ComputeWatchlistStates returns watchlist entries enriched with honest waiting states:
// "Fix ready", "Awaiting vendor", "Awaiting repo", "Awaiting advisory", or "Resolved".
func (s *Store) ComputeWatchlistStates(ctx context.Context) ([]models.WatchlistItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, vuln_id, label, notes, created_by, created_at
		FROM cve_watchlist ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	items := make([]models.WatchlistItem, 0)
	for rows.Next() {
		var w models.WatchlistItem
		if err := rows.Scan(&w.ID, &w.VulnID, &w.Label, &w.Notes, &w.CreatedBy, &w.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, w)
	}
	rows.Close()

	for i := range items {
		w := &items[i]
		var advCount int
		var advHasFix bool
		_ = s.pool.QueryRow(ctx, `
			SELECT COUNT(*), COALESCE(BOOL_OR(fixed_version <> ''), FALSE),
			       COALESCE(MAX(severity), ''), COALESCE(BOOL_OR(is_kev), FALSE),
			       COALESCE(MAX(cvss_score), 0), COALESCE(MAX(summary), '')
			FROM advisories WHERE UPPER(vuln_id) = UPPER($1)
		`, w.VulnID).Scan(&advCount, &advHasFix, &w.Severity, &w.IsKEV, &w.CVSSScore, &w.Summary)

		var openHosts, fixReadyHosts, resolvedHosts int
		_ = s.pool.QueryRow(ctx, `
			SELECT
				COUNT(DISTINCT asset_id) FILTER (WHERE state = 'open'),
				COUNT(DISTINCT asset_id) FILTER (WHERE state = 'open' AND fixed_version <> ''),
				COUNT(DISTINCT asset_id) FILTER (WHERE state IN ('verified', 'patched'))
			FROM findings WHERE UPPER(vuln_id) = UPPER($1)
		`, w.VulnID).Scan(&openHosts, &fixReadyHosts, &resolvedHosts)

		w.AffectedHosts = openHosts
		w.FixReadyHosts = fixReadyHosts

		switch {
		case openHosts > 0 && fixReadyHosts > 0:
			w.Status = "Fix ready"
		case openHosts > 0:
			w.Status = "Awaiting vendor"
		case advCount == 0:
			w.Status = "Awaiting advisory"
		case !advHasFix:
			w.Status = "Awaiting repo"
		case resolvedHosts >= 0:
			w.Status = "Resolved"
		}
	}
	return items, nil
}

// --- Job Runs (Automation Console) ---

func (s *Store) StartJobRun(ctx context.Context, jobName string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO job_runs (job_name, status) VALUES ($1, 'running') RETURNING id::text
	`, jobName).Scan(&id)
	return id, err
}

func (s *Store) FinishJobRun(ctx context.Context, id, status string, itemsProcessed int, errMsg string, durationMs int) {
	if id == "" {
		return
	}
	_, _ = s.pool.Exec(ctx, `
		UPDATE job_runs SET status = $2, items_processed = $3, error_msg = $4, duration_ms = $5, finished_at = NOW()
		WHERE id = $1
	`, id, status, itemsProcessed, errMsg, durationMs)
}

func (s *Store) ListJobRuns(ctx context.Context, limit int) ([]models.JobRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, job_name, status, items_processed, error_msg, duration_ms, started_at, finished_at
		FROM job_runs ORDER BY started_at DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.JobRun, 0)
	for rows.Next() {
		var j models.JobRun
		if err := rows.Scan(&j.ID, &j.JobName, &j.Status, &j.ItemsProcessed, &j.ErrorMsg, &j.DurationMs, &j.StartedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// --- Report Jobs ---

func (s *Store) RecordReportJob(ctx context.Context, requestedBy, format, scope string, filters map[string]any, rowCount, sizeBytes int) (models.ReportJob, error) {
	raw := []byte("{}")
	if filters != nil {
		if b, err := json.Marshal(filters); err == nil {
			raw = b
		}
	}
	var out models.ReportJob
	var retRaw []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO report_jobs (requested_by, format, scope, filters, row_count, size_bytes)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)
		RETURNING id::text, requested_by, format, scope, filters, row_count, size_bytes, created_at
	`, requestedBy, strings.ToLower(format), scope, string(raw), rowCount, sizeBytes).Scan(
		&out.ID, &out.RequestedBy, &out.Format, &out.Scope, &retRaw, &out.RowCount, &out.SizeBytes, &out.CreatedAt,
	)
	if len(retRaw) > 0 {
		_ = json.Unmarshal(retRaw, &out.Filters)
	}
	return out, err
}

func (s *Store) ListReportJobs(ctx context.Context, limit int) ([]models.ReportJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, requested_by, format, scope, filters, row_count, size_bytes, created_at
		FROM report_jobs ORDER BY created_at DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.ReportJob, 0)
	for rows.Next() {
		var r models.ReportJob
		var raw []byte
		if err := rows.Scan(&r.ID, &r.RequestedBy, &r.Format, &r.Scope, &raw, &r.RowCount, &r.SizeBytes, &r.CreatedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &r.Filters)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- 3-Level Software Rollup (Package -> Versions -> Hosts) ---

func sevRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func (s *Store) GetPackageRollups(ctx context.Context, q string, cveOnly bool) ([]models.PackageRollup, error) {
	query := `
		SELECT i.name, i.ecosystem, COALESCE(NULLIF(i.evr, ''), i.version) AS ver,
		       a.id::text, a.hostname
		FROM inventory_items_current i
		JOIN assets a ON a.id = i.asset_id
		WHERE i.collector_scope IN ('os_pkg', 'app_deps', 'sbom', 'hotfixes')
	`
	args := []any{}
	if q = strings.TrimSpace(q); q != "" {
		query += ` AND (i.name ILIKE $1 OR i.version ILIKE $1 OR i.evr ILIKE $1)`
		args = append(args, "%"+q+"%")
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type pkgKey struct{ name, eco string }
	type verAcc struct {
		hosts map[string]string // assetID -> hostname
		cves  int
		max   string
		fix   bool
		fver  string
		kev   bool
	}
	pkgMap := map[pkgKey]map[string]*verAcc{}
	for rows.Next() {
		var name, eco, ver, assetID, hostname string
		if err := rows.Scan(&name, &eco, &ver, &assetID, &hostname); err != nil {
			return nil, err
		}
		if ver == "" {
			ver = "unknown"
		}
		pk := pkgKey{strings.ToLower(name), eco}
		if pkgMap[pk] == nil {
			pkgMap[pk] = map[string]*verAcc{}
		}
		va := pkgMap[pk][ver]
		if va == nil {
			va = &verAcc{hosts: map[string]string{}}
			pkgMap[pk][ver] = va
		}
		va.hosts[assetID] = hostname
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Overlay open findings by (lower(package_name), installed_version).
	fRows, err := s.pool.Query(ctx, `
		SELECT LOWER(package_name), installed_version, severity, is_kev, fixed_version
		FROM findings WHERE state = 'open'
	`)
	if err == nil {
		defer fRows.Close()
		for fRows.Next() {
			var pname, iver, sev, fver string
			var kev bool
			if err := fRows.Scan(&pname, &iver, &sev, &kev, &fver); err != nil {
				continue
			}
			for pk, vers := range pkgMap {
				if pk.name != pname {
					continue
				}
				if va, ok := vers[iver]; ok {
					va.cves++
					if sevRank(sev) > sevRank(va.max) {
						va.max = sev
					}
					if kev {
						va.kev = true
					}
					if fver != "" {
						va.fix = true
						if va.fver == "" {
							va.fver = fver
						}
					}
				}
			}
		}
	}

	out := make([]models.PackageRollup, 0, len(pkgMap))
	for pk, vers := range pkgMap {
		r := models.PackageRollup{
			Name:         pk.name,
			Ecosystem:    pk.eco,
			VersionCount: len(vers),
			Versions:     make([]models.PackageVersionGroup, 0, len(vers)),
		}
		hostSet := map[string]struct{}{}
		for ver, va := range vers {
			hostnames := make([]string, 0, len(va.hosts))
			assetIDs := make([]string, 0, len(va.hosts))
			for aid, hn := range va.hosts {
				hostSet[aid] = struct{}{}
				assetIDs = append(assetIDs, aid)
				hostnames = append(hostnames, hn)
			}
			sort.Strings(hostnames)
			r.Versions = append(r.Versions, models.PackageVersionGroup{
				Version:   ver,
				HostCount: len(va.hosts),
				Hostnames: hostnames,
				AssetIDs:  assetIDs,
				OpenCVEs:  va.cves,
				MaxSev:    va.max,
				FixReady:  va.fix,
				FixedVer:  va.fver,
				IsKEV:     va.kev,
			})
			r.OpenCVEs += va.cves
			if va.fix {
				r.FixReadyCount += va.cves
			}
			if sevRank(va.max) > sevRank(r.MaxSeverity) {
				r.MaxSeverity = va.max
			}
			if va.kev {
				r.IsKEV = true
			}
		}
		if cveOnly && r.OpenCVEs == 0 {
			continue
		}
		r.TotalHosts = len(hostSet)
		sort.Slice(r.Versions, func(i, j int) bool {
			if r.Versions[i].OpenCVEs != r.Versions[j].OpenCVEs {
				return r.Versions[i].OpenCVEs > r.Versions[j].OpenCVEs
			}
			return r.Versions[i].HostCount > r.Versions[j].HostCount
		})
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsKEV != out[j].IsKEV {
			return out[i].IsKEV
		}
		if out[i].OpenCVEs != out[j].OpenCVEs {
			return out[i].OpenCVEs > out[j].OpenCVEs
		}
		return out[i].TotalHosts > out[j].TotalHosts
	})
	if len(out) > 400 {
		out = out[:400]
	}
	return out, nil
}

// --- Needs Attention Strip & Feed Freshness ---

func (s *Store) GetAttentionItems(ctx context.Context) ([]models.AttentionItem, *time.Time, bool, error) {
	items := make([]models.AttentionItem, 0)

	// 1. Feed freshness SLA (24h threshold)
	var lastSync *time.Time
	_ = s.pool.QueryRow(ctx, `
		SELECT finished_at FROM job_runs
		WHERE job_name = 'feed_sync' AND status = 'completed'
		ORDER BY finished_at DESC LIMIT 1
	`).Scan(&lastSync)

	feedStale := lastSync == nil || time.Since(*lastSync) > 24*time.Hour
	if feedStale {
		detail := "No completed threat-intel sync recorded yet."
		ts := time.Now().UTC()
		if lastSync != nil {
			detail = fmt.Sprintf("Last completed feed sync was %d hours ago.", int(time.Since(*lastSync).Hours()))
			ts = *lastSync
		}
		items = append(items, models.AttentionItem{
			ID:        "feed-stale",
			Type:      "feed_stale",
			Severity:  "high",
			Title:     "Threat-Intel Feed Sync Stale",
			Detail:    detail,
			Timestamp: ts,
		})
	}

	// 2. Stale hosts (>15m since heartbeat)
	hRows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, COALESCE(last_seen_at, created_at)
		FROM assets
		WHERE last_seen_at IS NULL OR last_seen_at < NOW() - INTERVAL '15 minutes'
		ORDER BY last_seen_at ASC NULLS FIRST LIMIT 10
	`)
	if err == nil {
		for hRows.Next() {
			var aid, host string
			var ts time.Time
			if err := hRows.Scan(&aid, &host, &ts); err == nil {
				items = append(items, models.AttentionItem{
					ID:        "stale-" + aid,
					Type:      "stale_host",
					Severity:  "medium",
					Title:     "Stale agent: " + host,
					Detail:    "No heartbeat received in over 15 minutes.",
					AssetID:   aid,
					Timestamp: ts,
				})
			}
		}
		hRows.Close()
	}

	// 3. Expiring / expired TLS certs (<30d)
	cRows, err := s.pool.Query(ctx, `
		SELECT i.asset_id::text, a.hostname, i.name, COALESCE(i.metadata->>'days_remaining', ''), i.updated_at
		FROM inventory_items_current i
		JOIN assets a ON a.id = i.asset_id
		WHERE i.collector_scope = 'network' AND i.item_type = 'tls_cert'
		LIMIT 50
	`)
	if err == nil {
		for cRows.Next() {
			var aid, host, name, daysStr string
			var ts time.Time
			if err := cRows.Scan(&aid, &host, &name, &daysStr, &ts); err != nil {
				continue
			}
			if daysStr == "" {
				continue
			}
			days, err := strconv.Atoi(daysStr)
			if err != nil || days > 30 {
				continue
			}
			sev := "high"
			title := fmt.Sprintf("TLS cert expiring in %dd: %s (%s)", days, name, host)
			if days <= 0 {
				sev = "critical"
				title = fmt.Sprintf("TLS cert EXPIRED: %s (%s)", name, host)
			}
			items = append(items, models.AttentionItem{
				ID:        "tls-" + aid + "-" + name,
				Type:      "tls_expiring",
				Severity:  sev,
				Title:     title,
				Detail:    "Rotate the hosted TLS certificate before service disruption.",
				AssetID:   aid,
				Timestamp: ts,
			})
		}
		cRows.Close()
	}

	// 4. Active CISA KEV findings
	kRows, err := s.pool.Query(ctx, `
		SELECT vuln_id, COUNT(DISTINCT asset_id), MAX(last_seen_at)
		FROM findings
		WHERE state = 'open' AND is_kev = TRUE
		GROUP BY vuln_id
		ORDER BY COUNT(DISTINCT asset_id) DESC LIMIT 10
	`)
	if err == nil {
		for kRows.Next() {
			var vid string
			var cnt int
			var ts time.Time
			if err := kRows.Scan(&vid, &cnt, &ts); err == nil {
				items = append(items, models.AttentionItem{
					ID:        "kev-" + vid,
					Type:      "kev_open",
					Severity:  "critical",
					Title:     fmt.Sprintf("Active KEV: %s (%d host(s))", vid, cnt),
					Detail:    "Actively exploited in the wild — prioritize remediation.",
					VulnID:    vid,
					Timestamp: ts,
				})
			}
		}
		kRows.Close()
	}

	return items, lastSync, feedStale, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
