package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/patchguard/patchguard/internal/config"
	"github.com/patchguard/patchguard/internal/cve"
	"github.com/patchguard/patchguard/internal/models"
	"github.com/patchguard/patchguard/internal/store"
)

// Server wires HTTP routes, agent WebSocket streams, SSE push, store, and CVE matching.
type Server struct {
	cfg      config.Config
	store    *store.Store
	hub      *AgentHub
	sse      *SSEBroker
	upgrader websocket.Upgrader
}

// NewServer creates a new API Server.
func NewServer(cfg config.Config, st *store.Store, hub *AgentHub, sse *SSEBroker) *Server {
	return &Server{
		cfg:   cfg,
		store: st,
		hub:   hub,
		sse:   sse,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func extractBearer(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if tok := r.Header.Get("X-Admin-Token"); tok != "" {
		return strings.TrimSpace(tok)
	}
	if tok := r.URL.Query().Get("token"); tok != "" {
		return strings.TrimSpace(tok)
	}
	return ""
}

func (s *Server) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AdminToken == "" {
			next.ServeHTTP(w, r)
			return
		}
		provided := extractBearer(r)
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.AdminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticateAgent(r *http.Request) (models.Asset, error) {
	raw := extractBearer(r)
	if raw == "" {
		return models.Asset{}, store.ErrInvalidToken
	}
	return s.store.AuthenticateAgent(r.Context(), store.HashToken(raw))
}

func (s *Server) decorateAssetOnline(a *models.Asset, onlineWS map[string]bool) {
	if onlineWS[a.ID] {
		a.Online = true
		return
	}
	if a.LastSeenAt != nil && time.Since(*a.LastSeenAt) < 2*time.Minute {
		a.Online = true
	}
}

// --- Control-plane / Dashboard endpoints ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbOK := s.store.Ping(r.Context()) == nil
	status := "ok"
	httpCode := http.StatusOK
	if !dbOK {
		status = "degraded"
		httpCode = http.StatusServiceUnavailable
	}
	writeJSON(w, httpCode, map[string]any{
		"status":      status,
		"db_ok":       dbOK,
		"sse_clients": s.sse.ClientCount(),
		"ws_agents":   len(s.hub.OnlineAssetIDs()),
		"time":        time.Now().UTC(),
	})
}

func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	summary, err := s.store.GetDashboardSummary(r.Context(), s.hub.OnlineAssetIDs())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	assets, err := s.store.ListAssets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	onlineWS := s.hub.OnlineAssetIDs()
	for i := range assets {
		s.decorateAssetOnline(&assets[i], onlineWS)
	}
	writeJSON(w, http.StatusOK, assets)
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	asset, err := s.store.GetAssetByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.decorateAssetOnline(&asset, s.hub.OnlineAssetIDs())
	writeJSON(w, http.StatusOK, asset)
}

func (s *Server) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	hostname, found, err := s.store.DeleteAsset(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	s.hub.DisconnectAsset(id)

	s.store.AppendAudit(r.Context(), "user", "console", "asset.deleted", "asset", id, map[string]any{
		"hostname": hostname,
	})
	s.sse.Broadcast("asset", map[string]any{
		"type":     "asset_deleted",
		"event":    "deleted",
		"asset_id": id,
		"hostname": hostname,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"id": id,
	})
}

func (s *Server) handleScanAsset(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	asset, err := s.store.GetAssetByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	payload := map[string]any{"requested_at": time.Now().UTC().Format(time.RFC3339), "force_full": true}
	cmd, err := s.store.CreateCommand(r.Context(), asset.ID, "scan_now", payload, "pending")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	dispatched := s.hub.SendCommand(asset.ID, cmd)
	if dispatched {
		cmd.Status = "delivered"
		_ = s.store.MarkCommandsDelivered(r.Context(), []string{cmd.ID})
	}

	s.store.AppendAudit(r.Context(), "user", "console", "asset.scan_requested", "asset", asset.ID, map[string]any{
		"hostname":   asset.Hostname,
		"command_id": cmd.ID,
		"dispatched": dispatched,
	})

	mode := "queued_offline"
	if dispatched {
		mode = "pushed_live"
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"command_id": cmd.ID,
		"asset_id":   asset.ID,
		"status":     cmd.Status,
		"delivery":   mode,
	})
}

func (s *Server) handleAssetInventory(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	scope := r.URL.Query().Get("scope")
	items, err := s.store.ListInventoryByAsset(r.Context(), id, scope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGlobalInventorySearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	scope := r.URL.Query().Get("scope")
	limit := 150
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 300 {
			limit = n
		}
	}
	hits, err := s.store.GlobalSearchInventory(r.Context(), q, scope, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hits)
}

type agentBinaryInfo struct {
	Filename    string `json:"filename"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Variant     string `json:"variant"`
	Description string `json:"description"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
	DownloadURL string `json:"download_url"`
	UpdatedAt   string `json:"updated_at"`
}

func (s *Server) handleListAgentBinaries(w http.ResponseWriter, r *http.Request) {
	dir := os.Getenv("DOWNLOADS_DIR")
	if dir == "" {
		dir = "/app/downloads"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, []agentBinaryInfo{})
		return
	}

	var out []agentBinaryInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "patchguard-agent") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		osName, arch, variant, desc := classifyAgentBinary(name)
		sum := fileSHA256(filepath.Join(dir, name))
		out = append(out, agentBinaryInfo{
			Filename:    name,
			OS:          osName,
			Arch:        arch,
			Variant:     variant,
			Description: desc,
			SizeBytes:   info.Size(),
			SHA256:      sum,
			DownloadURL: "/downloads/" + name,
			UpdatedAt:   info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Variant != out[j].Variant {
			return out[i].Variant < out[j].Variant
		}
		return out[i].OS < out[j].OS
	})
	writeJSON(w, http.StatusOK, out)
}

func classifyAgentBinary(name string) (osName, arch, variant, desc string) {
	variant = "lite"
	desc = "Option A — Lite Full-Host Agent (zero dependencies; OS, hotfixes, services, processes, apps, network & TLS certs)"
	if strings.Contains(name, "-deep") {
		variant = "deep"
		desc = "Option B — Deep SBOM Agent (30+ ecosystems via Syft when installed + built-in full-host fallback)"
	}
	switch {
	case strings.HasSuffix(name, ".exe"):
		osName, arch = "windows", "amd64"
	case strings.Contains(name, "-linux-"):
		osName, arch = "linux", "amd64"
	case strings.Contains(name, "-darwin-"):
		osName, arch = "macos", "arm64"
	case strings.Contains(name, "-freebsd-"):
		osName, arch = "freebsd", "amd64"
	default:
		osName, arch = "unknown", "amd64"
	}
	return
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) handleAssetFindings(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	state := r.URL.Query().Get("state")
	findings, err := s.store.ListFindings(r.Context(), state, "", false, id, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListTokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label        string   `json:"label"`
		Env          string   `json:"env"`
		TTLHours     int      `json:"ttl_hours"`
		MaxUses      int      `json:"max_uses"`
		AllowedCIDRs []string `json:"allowed_cidrs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	tok, err := s.store.CreateToken(r.Context(), req.Label, req.Env, req.TTLHours, req.MaxUses)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(req.AllowedCIDRs) > 0 {
		_ = s.store.SetTokenAllowedCIDRs(r.Context(), tok.ID, req.AllowedCIDRs)
		tok.AllowedCIDRs = req.AllowedCIDRs
	}
	s.store.AppendAudit(r.Context(), "user", "console", "token.created", "enrollment_token", tok.ID, map[string]any{
		"label":    tok.Label,
		"env":      tok.Env,
		"max_uses": tok.MaxUses,
	})
	writeJSON(w, http.StatusCreated, tok)
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	label, found, err := s.store.DeleteToken(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	s.store.AppendAudit(r.Context(), "user", "console", "token.deleted", "enrollment_token", id, map[string]any{
		"label": label,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleListAdvisories(w http.ResponseWriter, r *http.Request) {
	search := r.URL.Query().Get("q")
	severity := r.URL.Query().Get("severity")
	kevOnly := r.URL.Query().Get("kev") == "true"
	advs, err := s.store.ListAdvisories(r.Context(), search, kevOnly, severity)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, advs)
}

func (s *Server) handleGetAdvisory(w http.ResponseWriter, r *http.Request) {
	idOrVuln := chi.URLParam(r, "id")
	adv, affected, err := s.store.GetAdvisoryDetail(r.Context(), idOrVuln)
	if err != nil {
		writeError(w, http.StatusNotFound, "advisory not found")
		return
	}

	// Enrich live from NVD 2.0 / OSV.dev on first click if detailed fields are missing,
	// then cache back into PostgreSQL so subsequent clicks are instant.
	if cve.FetchLiveCVEDetails(r.Context(), &adv) {
		if updated, uerr := s.store.UpsertAdvisory(r.Context(), adv); uerr == nil {
			adv = updated
		}
	} else {
		cve.EnrichAdvisoryDefaults(&adv)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"advisory":          adv,
		"affected_findings": affected,
	})
}

// RunFeedSync pulls OSS advisories, persists them, and re-matches the fleet.
func (s *Server) RunFeedSync(ctx context.Context) (int, int, error) {
	synced, err := cve.SyncOSSFeeds(ctx)
	if err != nil {
		log.Printf("[feed-sync] remote fetch warning (using seed fallback): %v", err)
	}
	if len(synced) == 0 {
		synced = cve.SeedBuiltInAdvisories()
	}

	assets, err := s.store.ListAssets(ctx)
	if err != nil {
		return 0, 0, err
	}
	itemsByAsset, err := s.store.ListAllInventoryByAsset(ctx)
	if err != nil {
		return 0, 0, err
	}

	// Enrich with live OSV.dev + FIRST EPSS advisories for all packages currently installed across the fleet.
	assetsByID := make(map[string]models.Asset, len(assets))
	var flatItems []models.InventoryItem
	for _, a := range assets {
		assetsByID[a.ID] = a
		flatItems = append(flatItems, itemsByAsset[a.ID]...)
	}
	if osvAdvs := cve.SyncOSVForItems(ctx, assetsByID, flatItems); len(osvAdvs) > 0 {
		synced = append(synced, osvAdvs...)
	}

	upsertedCount, err := s.store.UpsertAdvisories(ctx, synced)
	if err != nil {
		return upsertedCount, 0, err
	}

	allAdvs, err := s.store.ListAdvisories(ctx, "", false, "")
	if err != nil {
		return upsertedCount, 0, err
	}

	newTotal := 0
	for _, asset := range assets {
		items := itemsByAsset[asset.ID]
		if len(items) == 0 {
			continue
		}
		matched := cve.MatchAssetAgainstAdvisories(asset, items, allAdvs)
		created, merr := s.store.UpsertFindings(ctx, matched)
		if merr != nil {
			log.Printf("[feed-sync] finding upsert error for %s: %v", asset.Hostname, merr)
			continue
		}
		if fixedCount, removedCount, rerr := s.store.ReconcileAssetFindings(ctx, asset.ID, items, matched); rerr == nil && (fixedCount > 0 || removedCount > 0) {
			s.store.AppendAudit(ctx, "system", "feed-sync", "findings.reconciled", "asset", asset.ID, map[string]any{
				"fixed_count":   fixedCount,
				"removed_count": removedCount,
			})
			s.sse.Broadcast("finding", map[string]any{
				"event":         "findings_reconciled",
				"asset_id":      asset.ID,
				"fixed_count":   fixedCount,
				"removed_count": removedCount,
			})
		}
		newTotal += len(created)
	}
	return upsertedCount, newTotal, nil
}

func (s *Server) handleSyncAdvisories(w http.ResponseWriter, r *http.Request) {
	advCount, newFindings, err := s.RunFeedSync(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", "console", "advisories.synced", "feed", "oss", map[string]any{
		"advisories_upserted": advCount,
		"new_findings":        newFindings,
	})
	s.sse.Broadcast("finding", map[string]any{"event": "sync_complete", "new_findings": newFindings})
	writeJSON(w, http.StatusOK, map[string]any{
		"advisories_upserted": advCount,
		"new_findings":        newFindings,
	})
}

func (s *Server) handleSimulateAdvisory(w http.ResponseWriter, r *http.Request) {
	var adv models.Advisory
	if err := json.NewDecoder(r.Body).Decode(&adv); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if adv.VulnID == "" {
		adv.VulnID = "CVE-2026-99999"
	}
	if adv.PackageName == "" {
		adv.PackageName = "openssl"
	}
	if adv.Source == "" {
		adv.Source = "simulated"
	}
	if adv.VersionScheme == "" {
		adv.VersionScheme = "generic"
	}
	if adv.CVSSScore == 0 {
		adv.CVSSScore = 9.8
	}
	if adv.EPSSScore == 0 {
		adv.EPSSScore = 0.85
	}
	if adv.Severity == "" {
		adv.Severity = "critical"
	}
	if adv.FixedVersion == "" && adv.AffectedRange == "" {
		adv.FixedVersion = "99.0.0"
	}
	if adv.Summary == "" {
		adv.Summary = "Simulated zero-day advisory dropped for real-time blast-radius verification."
	}
	adv.Status = "active"
	now := time.Now().UTC()
	adv.PublishedAt = now
	adv.ModifiedAt = now

	saved, err := s.store.UpsertAdvisory(r.Context(), adv)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	assets, err := s.store.ListAssets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	itemsByAsset, err := s.store.ListAllInventoryByAsset(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	matched := cve.MatchAdvisoryAgainstFleet(saved, assets, itemsByAsset)
	created, err := s.store.UpsertFindings(r.Context(), matched)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Build a single blast-radius notification collapsing all impacted assets.
	var notif models.Notification
	if len(matched) > 0 {
		rawNotif := cve.BuildBlastRadiusNotification(saved, matched)
		savedNotif, nerr := s.store.CreateNotification(r.Context(), rawNotif)
		if nerr == nil {
			notif = savedNotif
			s.sse.Broadcast("alert", savedNotif)
		}
	}

	s.sse.Broadcast("finding", map[string]any{
		"event":          "new_cve_drop",
		"vuln_id":        saved.VulnID,
		"matched_count":  len(matched),
		"created_count":  len(created),
		"package_name":   saved.PackageName,
		"severity":       saved.Severity,
		"is_kev":         saved.IsKEV,
	})

	s.store.AppendAudit(r.Context(), "user", "console", "advisory.simulated", "advisory", saved.ID, map[string]any{
		"vuln_id":       saved.VulnID,
		"package_name":  saved.PackageName,
		"matched_count": len(matched),
		"created_count": len(created),
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"advisory":       saved,
		"findings_count": len(matched),
		"created_count":  len(created),
		"findings":       matched,
		"notification":   notif,
	})
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	severity := r.URL.Query().Get("severity")
	kevOnly := r.URL.Query().Get("kev") == "true"
	assetID := r.URL.Query().Get("asset_id")
	vulnID := r.URL.Query().Get("vuln_id")

	findings, err := s.store.ListFindings(r.Context(), state, severity, kevOnly, assetID, vulnID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *Server) handleUpdateFinding(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	allowed := map[string]bool{
		"open": true, "in_progress": true, "patched": true, "pending_reboot": true,
		"pending_restart": true, "verified": true, "reopened": true,
		"accepted_risk": true, "false_positive": true, "not_applicable": true,
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if !allowed[state] {
		writeError(w, http.StatusBadRequest, "unsupported finding state")
		return
	}

	updated, err := s.store.UpdateFindingState(r.Context(), id, state)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "finding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", "console", "finding.state_updated", "finding", updated.ID, map[string]any{
		"vuln_id":   updated.VulnID,
		"new_state": updated.State,
		"hostname":  updated.Hostname,
	})
	s.sse.Broadcast("finding", map[string]any{"event": "updated", "finding": updated})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	unackedOnly := r.URL.Query().Get("unacked") == "true"
	items, err := s.store.ListNotifications(r.Context(), unackedOnly)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleAckNotification(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	n, err := s.store.AckNotification(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "notification not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", "console", "notification.acked", "notification", n.ID, map[string]any{
		"vuln_id": n.VulnID,
		"title":   n.Title,
	})
	writeJSON(w, http.StatusOK, n)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	logs, err := s.store.ListAuditLogs(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

// --- Agent endpoints (outbound-only over HTTPS/443 or custom port) ---

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollToken string              `json:"enroll_token"`
		Token       string              `json:"token"`
		AgentID     string              `json:"agent_id"`
		OSInfo      models.AssetContext `json:"os_info"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	rawEnroll := req.EnrollToken
	if rawEnroll == "" {
		rawEnroll = req.Token
	}
	if rawEnroll == "" {
		writeError(w, http.StatusBadRequest, "missing enroll_token")
		return
	}
	remoteIP := strings.Split(r.RemoteAddr, ":")[0]
	if allowed, cerr := s.store.CheckTokenCIDRAllowed(r.Context(), rawEnroll, remoteIP); cerr == nil && !allowed {
		s.store.AppendAudit(r.Context(), "agent", req.AgentID, "agent.enroll_cidr_denied", "enrollment_token", "", map[string]any{
			"remote_ip": remoteIP,
			"hostname":  req.OSInfo.Hostname,
		})
		writeError(w, http.StatusForbidden, "enrollment IP not in token CIDR allow-list")
		return
	}

	rawAgentToken, err := store.GenerateRandomToken("pg_agt_", 32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	tokenHash := store.HashToken(rawAgentToken)

	asset, cloneDetected, err := s.store.EnrollAsset(r.Context(), rawEnroll, req.AgentID, req.OSInfo, tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrInvalidToken) {
			s.store.AppendAudit(r.Context(), "agent", req.AgentID, "agent.enroll_denied", "enrollment_token", "", map[string]any{
				"hostname": req.OSInfo.Hostname,
			})
			writeError(w, http.StatusUnauthorized, "invalid or expired enrollment token")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.store.AppendAudit(r.Context(), "agent", asset.AgentID, "agent.enrolled", "asset", asset.ID, map[string]any{
		"hostname":       asset.Hostname,
		"distro":         asset.Distro,
		"clone_detected": cloneDetected,
	})

	if cloneDetected {
		n, nerr := s.store.CreateNotification(r.Context(), models.Notification{
			Type:          "clone_detected",
			Severity:      "high",
			Title:         "Duplicate host fingerprint detected",
			Message:       "Agent " + asset.AgentID + " (" + asset.Hostname + ") enrolled with a fingerprint matching another existing server (possible VM clone).",
			AffectedCount: 1,
		})
		if nerr == nil {
			s.sse.Broadcast("alert", n)
		}
	}

	s.sse.Broadcast("asset", map[string]any{"event": "enrolled", "asset": asset})

	writeJSON(w, http.StatusOK, map[string]any{
		"asset_id":       asset.ID,
		"agent_id":       asset.AgentID,
		"agent_token":    rawAgentToken,
		"clone_detected": cloneDetected,
	})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	asset, err := s.authenticateAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := s.store.TouchAssetHeartbeat(r.Context(), asset.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	pending, err := s.store.ListPendingCommands(r.Context(), asset.ID)
	if err == nil && len(pending) > 0 {
		ids := make([]string, 0, len(pending))
		for _, c := range pending {
			ids = append(ids, c.ID)
		}
		_ = s.store.MarkCommandsDelivered(r.Context(), ids)
	}

	s.sse.Broadcast("asset", map[string]any{"event": "heartbeat", "asset_id": asset.ID, "online": true})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"status":   "ok",
		"asset_id": asset.ID,
		"commands": pending,
	})
}

func (s *Server) handleAgentInventory(w http.ResponseWriter, r *http.Request) {
	asset, err := s.authenticateAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var report models.InventoryReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	updatedAsset, itemCount, err := s.store.IngestInventory(r.Context(), asset.ID, report)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Re-correlate this asset against all active advisories immediately.
	newFindingsCount := 0
	allItems, err := s.store.ListInventoryByAsset(r.Context(), updatedAsset.ID, "")
	if err == nil && len(allItems) > 0 {
		advs, aerr := s.store.ListAdvisories(r.Context(), "", false, "")
		if aerr == nil && len(advs) > 0 {
			matched := cve.MatchAssetAgainstAdvisories(updatedAsset, allItems, advs)
			created, ferr := s.store.UpsertFindings(r.Context(), matched)
			if ferr == nil {
				newFindingsCount = len(created)
				if report.Status == "ok" {
					if fixedCount, removedCount, rerr := s.store.ReconcileAssetFindings(r.Context(), updatedAsset.ID, allItems, matched); rerr == nil && (fixedCount > 0 || removedCount > 0) {
						s.store.AppendAudit(r.Context(), "agent", updatedAsset.AgentID, "findings.reconciled", "asset", updatedAsset.ID, map[string]any{
							"scope":         report.CollectorScope,
							"fixed_count":   fixedCount,
							"removed_count": removedCount,
						})
						s.sse.Broadcast("finding", map[string]any{
							"event":         "findings_reconciled",
							"asset_id":      updatedAsset.ID,
							"fixed_count":   fixedCount,
							"removed_count": removedCount,
						})
					}
				}
				if newFindingsCount > 0 {
					critOrKev := 0
					for _, cf := range created {
						if cf.IsKEV || strings.EqualFold(cf.Severity, "critical") {
							critOrKev++
						}
					}
					sev := "high"
					if critOrKev > 0 {
						sev = "critical"
					}
					n, nerr := s.store.CreateNotification(r.Context(), models.Notification{
						Type:          "cve_alert",
						Severity:      sev,
						Title:         "New vulnerabilities detected on " + updatedAsset.Hostname,
						Message:       strconv.Itoa(newFindingsCount) + " new CVE finding(s) detected on " + updatedAsset.Hostname + " (" + strconv.Itoa(critOrKev) + " critical/KEV).",
						AffectedCount: 1,
					})
					if nerr == nil {
						s.sse.Broadcast("alert", n)
					}
					s.sse.Broadcast("finding", map[string]any{
						"event":         "asset_matched",
						"asset_id":      updatedAsset.ID,
						"created_count": newFindingsCount,
					})
				}
			}
		}
		// Asynchronously query OSV.dev + FIRST EPSS for newly uploaded package/app scopes
		// so the agent never blocks and any newly discovered CVEs appear live via SSE.
		if report.CollectorScope == "os_pkg" || report.CollectorScope == "app_deps" || report.CollectorScope == "sbom" {
			go s.enrichAssetFromOSV(updatedAsset, allItems)
		}
	}

	s.store.AppendAudit(r.Context(), "agent", updatedAsset.AgentID, "inventory.ingested", "asset", updatedAsset.ID, map[string]any{
		"scope":        report.CollectorScope,
		"delta_mode":   report.DeltaMode,
		"status":       report.Status,
		"item_count":   itemCount,
		"new_findings": newFindingsCount,
	})
	s.sse.Broadcast("asset", map[string]any{"event": "inventory_updated", "asset_id": updatedAsset.ID, "item_count": itemCount})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"asset_id":     updatedAsset.ID,
		"items_stored": itemCount,
		"new_findings": newFindingsCount,
	})
}

func (s *Server) enrichAssetFromOSV(asset models.Asset, items []models.InventoryItem) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	advs := cve.SyncOSVForItems(ctx, map[string]models.Asset{asset.ID: asset}, items)
	if len(advs) == 0 {
		return
	}
	if _, err := s.store.UpsertAdvisories(ctx, advs); err != nil {
		log.Printf("[osv-enrich] upsert advisories failed for %s: %v", asset.Hostname, err)
		return
	}
	allAdvs, err := s.store.ListAdvisories(ctx, "", false, "")
	if err != nil {
		return
	}
	matched := cve.MatchAssetAgainstAdvisories(asset, items, allAdvs)
	created, err := s.store.UpsertFindings(ctx, matched)
	if err != nil {
		return
	}
	if fixedCount, removedCount, rerr := s.store.ReconcileAssetFindings(ctx, asset.ID, items, matched); rerr == nil && (fixedCount > 0 || removedCount > 0) {
		s.store.AppendAudit(ctx, "system", "osv-enrich", "findings.reconciled", "asset", asset.ID, map[string]any{
			"fixed_count":   fixedCount,
			"removed_count": removedCount,
		})
		s.sse.Broadcast("finding", map[string]any{
			"event":         "findings_reconciled",
			"asset_id":      asset.ID,
			"fixed_count":   fixedCount,
			"removed_count": removedCount,
		})
	}
	if len(created) == 0 {
		return
	}
	critOrKev := 0
	for _, cf := range created {
		if cf.IsKEV || strings.EqualFold(cf.Severity, "critical") {
			critOrKev++
		}
	}
	sev := "high"
	if critOrKev > 0 {
		sev = "critical"
	}
	n, nerr := s.store.CreateNotification(ctx, models.Notification{
		Type:          "cve_alert",
		Severity:      sev,
		Title:         "Live OSV vulnerabilities detected on " + asset.Hostname,
		Message:       strconv.Itoa(len(created)) + " new CVE finding(s) discovered via live OSV.dev feed on " + asset.Hostname + " (" + strconv.Itoa(critOrKev) + " critical/KEV).",
		AffectedCount: 1,
	})
	if nerr == nil {
		s.sse.Broadcast("alert", n)
	}
	s.sse.Broadcast("finding", map[string]any{
		"event":         "osv_enriched",
		"asset_id":      asset.ID,
		"created_count": len(created),
	})
}

func (s *Server) handleAgentStream(w http.ResponseWriter, r *http.Request) {
	asset, err := s.authenticateAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ac := s.hub.Register(asset.ID, conn)
	defer func() {
		s.hub.Unregister(asset.ID, ac)
		s.sse.Broadcast("asset", map[string]any{"event": "stream_closed", "asset_id": asset.ID, "online": false})
	}()

	_ = s.store.TouchAssetHeartbeat(r.Context(), asset.ID)
	s.sse.Broadcast("asset", map[string]any{"event": "online", "asset_id": asset.ID, "online": true})

	// Flush any commands queued while the agent was offline.
	if pending, perr := s.store.ListPendingCommands(r.Context(), asset.ID); perr == nil && len(pending) > 0 {
		delivered := make([]string, 0, len(pending))
		for _, cmd := range pending {
			if s.hub.SendCommand(asset.ID, cmd) {
				delivered = append(delivered, cmd.ID)
			}
		}
		_ = s.store.MarkCommandsDelivered(r.Context(), delivered)
	}

	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		_ = s.store.TouchAssetHeartbeat(context.Background(), asset.ID)
		return nil
	})

	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := ac.sendPing(); err != nil {
					return
				}
			}
		}
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		if msg, derr := decodeStreamMessage(raw); derr == nil && msg.Type == "heartbeat" {
			_ = s.store.TouchAssetHeartbeat(context.Background(), asset.ID)
		}
	}
}
