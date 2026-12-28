package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/patchguard/patchguard/internal/auth"
	"github.com/patchguard/patchguard/internal/models"
	"github.com/patchguard/patchguard/internal/notify"
	"github.com/patchguard/patchguard/internal/reports"
	"github.com/patchguard/patchguard/internal/store"
)

const sessionTTL = 24 * time.Hour

// --- Public Branding ---

func (s *Server) handleGetBranding(w http.ResponseWriter, r *http.Request) {
	b, err := s.store.GetBranding(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, models.BrandingSettings{
			CompanyName:  "PatchGuard",
			ProductName:  "PatchGuard Enterprise",
			ReportTitle:  "Vulnerability Assessment Report",
			ReportFooter: "Confidential — Internal Security Use Only",
			PrimaryColor: "#38bdf8",
		})
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleSaveBranding(w http.ResponseWriter, r *http.Request) {
	var req models.BrandingSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.CompanyName) == "" {
		req.CompanyName = "PatchGuard"
	}
	if strings.TrimSpace(req.ProductName) == "" {
		req.ProductName = "PatchGuard Enterprise"
	}
	if strings.TrimSpace(req.ReportTitle) == "" {
		req.ReportTitle = "Vulnerability Assessment Report"
	}
	if strings.TrimSpace(req.PrimaryColor) == "" {
		req.PrimaryColor = "#38bdf8"
	}
	if len(req.LogoDataURL) > 750*1024 {
		writeError(w, http.StatusBadRequest, "logo image too large (max ~512 KB)")
		return
	}
	saved, err := s.store.SaveBranding(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "branding.updated", "branding", "default", map[string]any{
		"company_name": saved.CompanyName,
		"product_name": saved.ProductName,
	})
	writeJSON(w, http.StatusOK, saved)
}

// --- Authentication ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	user, pwHash, err := s.store.GetUserByUsernameWithHash(r.Context(), req.Username)
	if err != nil || !strings.EqualFold(user.Status, "active") || !auth.VerifyPassword(pwHash, req.Password) {
		s.store.AppendAudit(r.Context(), "user", req.Username, "auth.login_failed", "user", "", map[string]any{
			"ip": r.RemoteAddr,
		})
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	rawToken, err := auth.GenerateSessionToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	if err := s.store.CreateSession(r.Context(), user.ID, auth.HashToken(rawToken), r.RemoteAddr, r.UserAgent(), sessionTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist session")
		return
	}
	s.store.TouchUserLogin(r.Context(), user.ID)
	s.store.AppendAudit(r.Context(), "user", user.Username, "auth.login_success", "user", user.ID, map[string]any{
		"role": user.Role,
		"ip":   r.RemoteAddr,
	})

	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"user":  user,
		"token": rawToken,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := extractSessionToken(r); tok != "" {
		s.store.DeleteSession(r.Context(), auth.HashToken(tok))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || u.ID == "env-admin" {
		writeError(w, http.StatusBadRequest, "password change unavailable for this session")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	_, pwHash, err := s.store.GetUserByIDWithHash(r.Context(), u.ID)
	if err != nil || !auth.VerifyPassword(pwHash, req.CurrentPassword) {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), u.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", u.Username, "auth.password_changed", "user", u.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Admin User Management ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		FullName string `json:"full_name"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if req.Role == "" {
		req.Role = "viewer"
	}
	if !auth.ValidRole(req.Role) {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	pwHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.store.CreateUser(r.Context(), req.Username, req.Email, req.FullName, pwHash, req.Role)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create user (username may already exist)")
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "user.created", "user", u.ID, map[string]any{
		"username": u.Username,
		"role":     u.Role,
	})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Email    string `json:"email"`
		FullName string `json:"full_name"`
		Role     string `json:"role"`
		Status   string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Role != "" && !auth.ValidRole(req.Role) {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	if req.Status != "" && req.Status != "active" && req.Status != "disabled" {
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}
	// Protect against locking out the last active admin.
	existing, _, err := s.store.GetUserByIDWithHash(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	demotingAdmin := existing.Role == "admin" && existing.Status == "active" &&
		((req.Role != "" && req.Role != "admin") || req.Status == "disabled")
	if demotingAdmin {
		if cnt, cerr := s.store.CountActiveAdmins(r.Context()); cerr == nil && cnt <= 1 {
			writeError(w, http.StatusBadRequest, "cannot disable or demote the last active admin")
			return
		}
	}
	updated, err := s.store.UpdateUser(r.Context(), id, req.Email, req.FullName, req.Role, req.Status)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "user.updated", "user", updated.ID, map[string]any{
		"username": updated.Username,
		"role":     updated.Role,
		"status":   updated.Status,
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleResetUserPassword(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pwHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), id, pwHash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "user.password_reset", "user", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if u := currentUser(r); u != nil && u.ID == id {
		writeError(w, http.StatusBadRequest, "cannot delete your own active account")
		return
	}
	existing, _, err := s.store.GetUserByIDWithHash(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if existing.Role == "admin" && existing.Status == "active" {
		if cnt, cerr := s.store.CountActiveAdmins(r.Context()); cerr == nil && cnt <= 1 {
			writeError(w, http.StatusBadRequest, "cannot delete the last active admin")
			return
		}
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "user.deleted", "user", id, map[string]any{
		"username": existing.Username,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// --- Admin SMTP & Alert Rules ---

func (s *Server) handleGetSMTP(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.store.GetSMTPSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleSaveSMTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled           bool     `json:"enabled"`
		Host              string   `json:"host"`
		Port              int      `json:"port"`
		TLSMode           string   `json:"tls_mode"`
		Username          string   `json:"username"`
		Password          string   `json:"password"`
		FromAddress       string   `json:"from_address"`
		FromName          string   `json:"from_name"`
		DefaultRecipients []string `json:"default_recipients"`
		CooldownMinutes   int      `json:"cooldown_minutes"`
		DigestEnabled     bool     `json:"digest_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	keepExisting := req.Password == ""
	enc := ""
	if !keepExisting {
		var err error
		enc, err = auth.EncryptSecret(s.cfg.AppSecretKey, req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "cannot encrypt SMTP password: "+err.Error())
			return
		}
	}
	saved, err := s.store.SaveSMTPSettings(r.Context(), models.SMTPSettings{
		Enabled:           req.Enabled,
		Host:              strings.TrimSpace(req.Host),
		Port:              req.Port,
		TLSMode:           strings.ToLower(strings.TrimSpace(req.TLSMode)),
		Username:          strings.TrimSpace(req.Username),
		FromAddress:       strings.TrimSpace(req.FromAddress),
		FromName:          strings.TrimSpace(req.FromName),
		DefaultRecipients: req.DefaultRecipients,
		CooldownMinutes:   req.CooldownMinutes,
		DigestEnabled:     req.DigestEnabled,
	}, enc, keepExisting)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "smtp.updated", "smtp_settings", "default", map[string]any{
		"enabled": saved.Enabled,
		"host":    saved.Host,
		"port":    saved.Port,
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To string `json:"to"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	cfg, enc, err := s.store.GetSMTPSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.TrimSpace(cfg.Host) == "" {
		writeError(w, http.StatusBadRequest, "SMTP host is not configured")
		return
	}
	pw := ""
	if enc != "" {
		pw, err = auth.DecryptSecret(s.cfg.AppSecretKey, enc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to decrypt SMTP password")
			return
		}
	}
	recipients := cfg.DefaultRecipients
	if strings.TrimSpace(req.To) != "" {
		recipients = []string{strings.TrimSpace(req.To)}
	}
	if len(recipients) == 0 {
		writeError(w, http.StatusBadRequest, "provide a recipient email or configure default_recipients")
		return
	}

	subject := "PatchGuard Test Email Alert"
	textBody := "This is a test email sent from PatchGuard confirming your SMTP configuration works."
	htmlBody := "<h3>PatchGuard SMTP Test</h3><p>Your outbound email alerting configuration is working properly.</p>"

	sendErr := notify.SendEmail(notify.SMTPConfig{
		Host:        cfg.Host,
		Port:        cfg.Port,
		TLSMode:     cfg.TLSMode,
		Username:    cfg.Username,
		Password:    pw,
		FromAddress: cfg.FromAddress,
		FromName:    cfg.FromName,
	}, recipients, subject, htmlBody, textBody)

	status := "sent"
	errMsg := ""
	if sendErr != nil {
		status = "failed"
		errMsg = sendErr.Error()
	}
	s.store.RecordDelivery(r.Context(), models.NotificationDelivery{
		Channel:   "email",
		Target:    strings.Join(recipients, ", "),
		EventType: "smtp_test",
		Subject:   subject,
		Status:    status,
		ErrorMsg:  errMsg,
		Attempts:  1,
	})
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "smtp.test_sent", "smtp_settings", "default", map[string]any{
		"status": status,
		"to":     recipients,
	})
	if sendErr != nil {
		writeError(w, http.StatusBadGateway, "SMTP send failed: "+sendErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent_to": recipients})
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListAlertRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	var req models.AlertRule
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "rule name is required")
		return
	}
	if req.Channel == "" || req.Channel == "webhook" {
		if strings.HasPrefix(strings.ToLower(req.Target), "http") {
			req.Channel = notify.DetectWebhookFormat(req.Target)
		} else {
			req.Channel = "email"
		}
	}
	saved, err := s.store.CreateAlertRule(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "alert_rule.created", "alert_rule", saved.ID, map[string]any{
		"name":    saved.Name,
		"channel": saved.Channel,
	})
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteAlertRule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "alert_rule.deleted", "alert_rule", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDeliveries(r.Context(), 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

// --- Wave 1 Quick Wins: Packages, Watchlist, Attention, Automation ---

func (s *Server) handleListPackages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	cveOnly := r.URL.Query().Get("cve_only") == "true"
	rollups, err := s.store.GetPackageRollups(r.Context(), q, cveOnly)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rollups)
}

func (s *Server) handleListWatchlist(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ComputeWatchlistStates(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleAddWatchlist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VulnID string `json:"vuln_id"`
		Label  string `json:"label"`
		Notes  string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.VulnID) == "" {
		writeError(w, http.StatusBadRequest, "vuln_id is required")
		return
	}
	saved, err := s.store.AddWatchlistItem(r.Context(), req.VulnID, req.Label, req.Notes, currentUsername(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "watchlist.added", "cve_watchlist", saved.ID, map[string]any{
		"vuln_id": saved.VulnID,
	})
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleDeleteWatchlist(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteWatchlistItem(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "watchlist item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "watchlist.removed", "cve_watchlist", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleAttention(w http.ResponseWriter, r *http.Request) {
	items, lastSync, feedStale, err := s.store.GetAttentionItems(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":          items,
		"last_feed_sync": lastSync,
		"feed_stale":     feedStale,
	})
}

func (s *Server) handleListAutomationJobs(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.ListJobRuns(r.Context(), 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schedules": []map[string]any{
			{"name": "feed_sync", "label": "OSS Threat-Intel Sync (KEV + OSV + EPSS)", "interval": s.cfg.FeedSyncInterval.String()},
			{"name": "fleet_rescan", "label": "Fleet Scan Now (All Online Agents)", "interval": "on-demand"},
		},
		"runs": runs,
	})
}

func (s *Server) handleRunAutomationJob(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	switch name {
	case "feed_sync":
		jobID, _ := s.store.StartJobRun(r.Context(), "feed_sync")
		start := time.Now()
		advs, newF, err := s.RunFeedSync(r.Context())
		dur := int(time.Since(start).Milliseconds())
		if err != nil {
			s.store.FinishJobRun(r.Context(), jobID, "failed", advs, err.Error(), dur)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.store.FinishJobRun(r.Context(), jobID, "completed", advs, "", dur)
		s.store.AppendAudit(r.Context(), "user", currentUsername(r), "job.executed", "job", "feed_sync", map[string]any{
			"advisories":   advs,
			"new_findings": newF,
		})
		writeJSON(w, http.StatusOK, map[string]any{"job": name, "status": "completed", "advisories": advs, "new_findings": newF})
	case "fleet_rescan":
		jobID, _ := s.store.StartJobRun(r.Context(), "fleet_rescan")
		start := time.Now()
		assets, err := s.store.ListAssets(r.Context())
		if err != nil {
			s.store.FinishJobRun(r.Context(), jobID, "failed", 0, err.Error(), int(time.Since(start).Milliseconds()))
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		pushed := 0
		for _, a := range assets {
			cmd, cerr := s.store.CreateCommand(r.Context(), a.ID, "scan_now", map[string]any{"force_full": true, "source": "automation"}, "pending")
			if cerr != nil {
				continue
			}
			if s.hub.SendCommand(a.ID, cmd) {
				_ = s.store.MarkCommandsDelivered(r.Context(), []string{cmd.ID})
				pushed++
			}
		}
		s.store.FinishJobRun(r.Context(), jobID, "completed", len(assets), "", int(time.Since(start).Milliseconds()))
		s.store.AppendAudit(r.Context(), "user", currentUsername(r), "job.executed", "job", "fleet_rescan", map[string]any{
			"total_assets": len(assets),
			"pushed_live":  pushed,
		})
		writeJSON(w, http.StatusOK, map[string]any{"job": name, "status": "completed", "total_assets": len(assets), "pushed_live": pushed})
	default:
		writeError(w, http.StatusNotFound, "unknown job name")
	}
}

// --- Nessus-Style Report Generation (.xlsx & .csv) ---

func (s *Server) buildAndStreamReport(w http.ResponseWriter, r *http.Request, scopeLabel, assetID string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "xlsx"
	}
	if format != "csv" && format != "xlsx" {
		writeError(w, http.StatusBadRequest, "format must be csv or xlsx")
		return
	}

	severity := r.URL.Query().Get("severity")
	state := r.URL.Query().Get("state")
	kevOnly := r.URL.Query().Get("kev") == "true"
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	findings, err := s.store.ListFindings(r.Context(), state, severity, kevOnly, assetID, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if q != "" {
		filtered := make([]models.Finding, 0, len(findings))
		for _, f := range findings {
			if strings.Contains(strings.ToLower(f.VulnID), q) ||
				strings.Contains(strings.ToLower(f.PackageName), q) ||
				strings.Contains(strings.ToLower(f.Hostname), q) ||
				strings.Contains(strings.ToLower(f.Summary), q) {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	assets, _ := s.store.ListAssets(r.Context())
	onlineWS := s.hub.OnlineAssetIDs()
	assetsByID := make(map[string]models.Asset, len(assets))
	for _, a := range assets {
		s.decorateAssetOnline(&a, onlineWS)
		assetsByID[a.ID] = a
	}

	advs, _ := s.store.ListAdvisories(r.Context(), "", false, "")
	advsByID := make(map[string]models.Advisory, len(advs))
	for _, a := range advs {
		advsByID[a.ID] = a
	}

	brandModel, _ := s.store.GetBranding(r.Context())
	branding := reports.Branding{
		CompanyName:  brandModel.CompanyName,
		ProductName:  brandModel.ProductName,
		ReportTitle:  brandModel.ReportTitle,
		ReportFooter: brandModel.ReportFooter,
		LogoDataURL:  brandModel.LogoDataURL,
		PrimaryColor: brandModel.PrimaryColor,
	}

	var data []byte
	var contentType, ext string
	if format == "csv" {
		data, err = reports.BuildCSV(findings, assetsByID, advsByID)
		contentType = "text/csv; charset=utf-8"
		ext = "csv"
	} else {
		data, err = reports.BuildXLSX(branding, findings, assetsByID, advsByID, scopeLabel)
		contentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
		ext = "xlsx"
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "report generation failed: "+err.Error())
		return
	}

	filters := map[string]any{"severity": severity, "state": state, "kev": kevOnly, "q": q, "asset_id": assetID}
	_, _ = s.store.RecordReportJob(r.Context(), currentUsername(r), format, scopeLabel, filters, len(findings), len(data))
	s.store.AppendAudit(r.Context(), "user", currentUsername(r), "report.exported", "report", scopeLabel, map[string]any{
		"format":     format,
		"row_count":  len(findings),
		"size_bytes": len(data),
	})

	filename := fmt.Sprintf("patchguard-%s-%s.%s", sanitizeFilename(scopeLabel), time.Now().UTC().Format("20060102-150405"), ext)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleExportFindingsReport(w http.ResponseWriter, r *http.Request) {
	assetID := r.URL.Query().Get("asset_id")
	scope := "fleet"
	if assetID != "" {
		if a, err := s.store.GetAssetByID(r.Context(), assetID); err == nil {
			scope = a.Hostname
		}
	}
	s.buildAndStreamReport(w, r, scope, assetID)
}

func (s *Server) handleExportAssetReport(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	a, err := s.store.GetAssetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	s.buildAndStreamReport(w, r, a.Hostname, id)
}

func (s *Server) handleReportHistory(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.store.ListReportJobs(r.Context(), 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, jobs)
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "report"
	}
	if len(out) > 48 {
		return out[:48]
	}
	return out
}

// RunScheduledFeedSync executes feed sync while recording a job_runs row for the Automation console.
func (s *Server) RunScheduledFeedSync(ctx context.Context) (int, int, error) {
	jobID, _ := s.store.StartJobRun(ctx, "feed_sync")
	start := time.Now()
	advs, newF, err := s.RunFeedSync(ctx)
	dur := int(time.Since(start).Milliseconds())
	if err != nil {
		s.store.FinishJobRun(ctx, jobID, "failed", advs, err.Error(), dur)
		return advs, newF, err
	}
	s.store.FinishJobRun(ctx, jobID, "completed", advs, "", dur)
	return advs, newF, nil
}
