package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/patchguard/patchguard/internal/auth"
	"github.com/patchguard/patchguard/internal/cve"
	"github.com/patchguard/patchguard/internal/evidence"
	"github.com/patchguard/patchguard/internal/models"
	"github.com/patchguard/patchguard/internal/posture"
	"github.com/patchguard/patchguard/internal/scanner"
)

// --- Agentless Credential Vault ---

func (s *Server) handleListScanCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.store.ListScanCredentials(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, creds)
}

func (s *Server) handleCreateScanCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Protocol    string `json:"protocol"`
		Username    string `json:"username"`
		Secret      string `json:"secret"`
		PrivateKey  string `json:"private_key"`
		Passphrase  string `json:"passphrase"`
		Port        int    `json:"port"`
		HostKeyFP   string `json:"host_key_fp"`
		TOFUEnabled *bool  `json:"tofu_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Protocol) == "" {
		writeError(w, http.StatusBadRequest, "name and protocol are required")
		return
	}
	var secEnc, keyEnc, passEnc string
	var err error
	if req.Secret != "" {
		secEnc, err = auth.EncryptSecret(s.cfg.AppSecretKey, req.Secret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encrypt secret")
			return
		}
	}
	if req.PrivateKey != "" {
		keyEnc, err = auth.EncryptSecret(s.cfg.AppSecretKey, req.PrivateKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encrypt private key")
			return
		}
	}
	if req.Passphrase != "" {
		passEnc, err = auth.EncryptSecret(s.cfg.AppSecretKey, req.Passphrase)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encrypt passphrase")
			return
		}
	}
	tofu := true
	if req.TOFUEnabled != nil {
		tofu = *req.TOFUEnabled
	}
	actor := actorName(r)
	created, err := s.store.CreateScanCredential(r.Context(), req.Name, req.Protocol, req.Username, secEnc, keyEnc, passEnc, req.Port, req.HostKeyFP, tofu, actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "scanner.credential_created", "scan_credential", created.ID, map[string]any{
		"name":     created.Name,
		"protocol": created.Protocol,
	})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteScanCredential(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteScanCredential(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actorName(r), "scanner.credential_deleted", "scan_credential", id, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Agentless Scan Targets & Runs ---

func (s *Server) handleListScanTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.store.ListScanTargets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, targets)
}

func (s *Server) handleCreateScanTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		Targets      []string `json:"targets"`
		Protocol     string   `json:"protocol"`
		Port         int      `json:"port"`
		CredentialID string   `json:"credential_id"`
		ScheduleCron string   `json:"schedule_cron"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Name) == "" || len(req.Targets) == 0 {
		writeError(w, http.StatusBadRequest, "name and targets are required")
		return
	}
	if req.Protocol == "" {
		req.Protocol = "ssh"
	}
	created, err := s.store.CreateScanTarget(r.Context(), req.Name, req.Protocol, req.Port, req.Targets, req.CredentialID, req.ScheduleCron)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actorName(r), "scanner.target_created", "scan_target", created.ID, map[string]any{
		"name":     created.Name,
		"protocol": created.Protocol,
		"targets":  created.Targets,
	})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteScanTarget(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteScanTarget(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleListScanRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.ListScanRuns(r.Context(), 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) handleRunScanTarget(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	target, err := s.store.GetScanTarget(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan target not found")
		return
	}
	run, err := s.store.CreateScanRun(r.Context(), target.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	actor := actorName(r)
	s.store.AppendAudit(r.Context(), "user", actor, "scanner.run_started", "scan_target", target.ID, map[string]any{"run_id": run.ID})

	go s.executeAgentlessScan(target, run.ID)
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) executeAgentlessScan(target models.ScanTarget, runID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	logs := []string{fmt.Sprintf("Starting read-only %s scan for target %s (%d host entries)", target.Protocol, target.Name, len(target.Targets))}
	var cred models.ScanCredential
	var secPlain, keyPlain, passPlain string
	if target.CredentialID != "" {
		var secEnc, keyEnc, passEnc string
		var err error
		cred, secEnc, keyEnc, passEnc, err = s.store.GetScanCredentialEncrypted(ctx, target.CredentialID)
		if err != nil {
			_ = s.store.FinishScanRun(ctx, runID, target.ID, "failed", 0, 0, 0, "credential lookup failed", append(logs, err.Error()))
			return
		}
		if secEnc != "" {
			secPlain, _ = auth.DecryptSecret(s.cfg.AppSecretKey, secEnc)
		}
		if keyEnc != "" {
			keyPlain, _ = auth.DecryptSecret(s.cfg.AppSecretKey, keyEnc)
		}
		if passEnc != "" {
			passPlain, _ = auth.DecryptSecret(s.cfg.AppSecretKey, passEnc)
		}
	}

	advs, _ := s.store.ListAdvisories(ctx, "", false, "")
	hostsScanned, itemsTotal, findingsTotal := 0, 0, 0
	var errs []string

	for _, host := range target.Targets {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		cfg := scanner.ScanConfig{
			Host:        host,
			Port:        target.Port,
			Protocol:    target.Protocol,
			Username:    cred.Username,
			Password:    secPlain,
			PrivateKey:  keyPlain,
			Passphrase:  passPlain,
			HostKeyFP:   cred.HostKeyFP,
			TOFUEnabled: cred.TOFUEnabled || cred.HostKeyFP == "",
		}
		res, err := scanner.ScanHost(ctx, cfg)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", host, err))
			logs = append(logs, fmt.Sprintf("[WARN] %s: %v", host, err))
			continue
		}
		hostsScanned++
		logs = append(logs, res.Logs...)
		if res.NewHostKeyFP != "" && cred.ID != "" && cred.HostKeyFP == "" {
			_ = s.store.UpdateCredentialHostKey(ctx, cred.ID, res.NewHostKeyFP)
			logs = append(logs, fmt.Sprintf("Pinned SSH host key %s for credential %s", res.NewHostKeyFP, cred.Name))
		}

		asset, shadowedByAgent, aerr := s.store.UpsertAgentlessAsset(ctx, res.OSInfo, res.PendingReboot)
		if aerr != nil {
			errs = append(errs, fmt.Sprintf("%s upsert: %v", host, aerr))
			continue
		}
		if shadowedByAgent {
			logs = append(logs, fmt.Sprintf("Host %s already managed by exact Go agent (%s) — keeping agent telemetry authoritative", host, asset.Hostname))
			continue
		}
		if len(res.Items) > 0 {
			_, cnt, ierr := s.store.IngestInventory(ctx, asset.ID, models.InventoryReport{
				AgentID:        asset.AgentID,
				AssetID:        asset.ID,
				CollectorScope: "os_pkg",
				Status:         "ok",
				OSInfo:         res.OSInfo,
				Items:          res.Items,
				DeltaMode:      "full",
			})
			if ierr == nil {
				itemsTotal += cnt
			}
			allItems, _ := s.store.ListInventoryByAsset(ctx, asset.ID, "")
			matched := cve.MatchAssetAgainstAdvisories(asset, allItems, advs)
			created, _ := s.store.UpsertFindings(ctx, matched)
			_, _, _ = s.store.ReconcileAssetFindings(ctx, asset.ID, allItems, matched)
			findingsTotal += len(created)
		}
	}

	status := "completed"
	if len(errs) > 0 && hostsScanned == 0 {
		status = "failed"
	} else if len(errs) > 0 {
		status = "partial"
	}
	_ = s.store.FinishScanRun(ctx, runID, target.ID, status, hostsScanned, itemsTotal, findingsTotal, strings.Join(errs, "; "), logs)
	s.sse.Broadcast("asset", map[string]any{"event": "agentless_scan_complete", "target_id": target.ID, "status": status})
}

// --- Read-Only Compliance Scorecard & Exceptions ---

func (s *Server) handleGetPosture(w http.ResponseWriter, r *http.Request) {
	assets, err := s.store.ListAssets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	itemsByAsset, _ := s.store.ListAllInventoryByAsset(r.Context())
	allFindings, _ := s.store.ListFindings(r.Context(), "", "", false, "", "")
	exList, _ := s.store.ListPolicyExceptions(r.Context())

	findingsByAsset := make(map[string][]models.Finding)
	for _, f := range allFindings {
		findingsByAsset[f.AssetID] = append(findingsByAsset[f.AssetID], f)
	}
	exByAsset := make(map[string]map[string]models.PolicyException)
	for _, ex := range exList {
		if exByAsset[ex.AssetID] == nil {
			exByAsset[ex.AssetID] = make(map[string]models.PolicyException)
		}
		exByAsset[ex.AssetID][ex.CheckID] = ex
	}

	now := time.Now().UTC()
	var checks []models.PostureCheckResult
	passCount, failCount, unknownCount, exceptedCount := 0, 0, 0, 0
	for _, a := range assets {
		res := posture.EvaluateAsset(a, itemsByAsset[a.ID], findingsByAsset[a.ID], exByAsset[a.ID], now)
		for _, c := range res {
			switch c.Status {
			case "pass":
				passCount++
			case "fail":
				failCount++
			case "excepted":
				exceptedCount++
			default:
				unknownCount++
			}
			checks = append(checks, c)
		}
	}

	total := passCount + failCount + unknownCount + exceptedCount
	scorePct := 100
	if total > 0 {
		scorePct = ((passCount + exceptedCount) * 100) / total
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"score_pct":      scorePct,
		"pass_count":     passCount,
		"fail_count":     failCount,
		"unknown_count":  unknownCount,
		"excepted_count": exceptedCount,
		"checks":         checks,
		"exceptions":     exList,
	})
}

func (s *Server) handleCreatePolicyException(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssetID string `json:"asset_id"`
		CheckID string `json:"check_id"`
		Reason  string `json:"reason"`
		Days    int    `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.AssetID == "" || req.CheckID == "" {
		writeError(w, http.StatusBadRequest, "asset_id and check_id are required")
		return
	}
	actor := actorName(r)
	ex, err := s.store.UpsertPolicyException(r.Context(), req.AssetID, req.CheckID, req.Reason, actor, actor, req.Days)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "posture.exception_created", "policy_exception", ex.ID, map[string]any{"check_id": req.CheckID})
	writeJSON(w, http.StatusCreated, ex)
}

func (s *Server) handleDeletePolicyException(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeletePolicyException(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Dynamic Host Labels & Repositories ---

func (s *Server) handleListHostLabels(w http.ResponseWriter, r *http.Request) {
	labels, err := s.store.ListHostLabels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, labels)
}

func (s *Server) handleCreateHostLabel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Color       string `json:"color"`
		Description string `json:"description"`
		RuleField   string `json:"rule_field"`
		RuleOp      string `json:"rule_op"`
		RuleValue   string `json:"rule_value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.RuleField) == "" {
		writeError(w, http.StatusBadRequest, "name and rule_field are required")
		return
	}
	l, err := s.store.CreateHostLabel(r.Context(), req.Name, req.Color, req.Description, req.RuleField, req.RuleOp, req.RuleValue)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) handleDeleteHostLabel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteHostLabel(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleListRepositories(w http.ResponseWriter, r *http.Request) {
	repos, err := s.store.ListRepositories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, repos)
}

// --- Declarative Patch Management Campaigns ---

func (s *Server) handleListPatchCampaigns(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListPatchCampaigns(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreatePatchCampaign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		Mode         string   `json:"mode"`
		RingStrategy string   `json:"ring_strategy"`
		OnlyWithCVEs *bool    `json:"only_with_cves"`
		AssetIDs     []string `json:"asset_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "CVE Patch Wave " + time.Now().Format("2006-01-02 15:04")
	}
	onlyCVEs := true
	if req.OnlyWithCVEs != nil {
		onlyCVEs = *req.OnlyWithCVEs
	}
	actor := actorName(r)
	c, err := s.store.CreatePatchCampaign(r.Context(), req.Name, req.Mode, req.RingStrategy, onlyCVEs, actor, req.AssetIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "patch.campaign_created", "patch_campaign", c.ID, map[string]any{
		"mode":        c.Mode,
		"total_tasks": c.TotalTasks,
	})
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleGetPatchCampaign(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.GetPatchCampaign(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleApprovePatchCampaign(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	actor := actorName(r)
	if err := s.store.ApprovePatchCampaign(r.Context(), id, actor); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "patch.campaign_approved", "patch_campaign", id, nil)
	c, _ := s.store.GetPatchCampaign(r.Context(), id)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleRunPatchCampaign(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	c, err := s.store.GetPatchCampaign(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	if c.Mode != "apply" || (c.Status != "approved" && c.Status != "draft" && c.Status != "pending_approval") {
		writeError(w, http.StatusBadRequest, "campaign must be approved in apply mode before execution")
		return
	}
	actor := actorName(r)
	_ = s.store.UpdatePatchCampaignStatus(r.Context(), id, "running", "Dispatching allowlisted package upgrades to live agents")
	s.store.AppendAudit(r.Context(), "user", actor, "patch.campaign_started", "patch_campaign", id, nil)

	// Group tasks by assetID and dispatch declarative patch_packages commands.
	byAsset := make(map[string][]models.PatchCampaignTask)
	for _, t := range c.Tasks {
		byAsset[t.AssetID] = append(byAsset[t.AssetID], t)
	}
	dispatched := 0
	for assetID, tasks := range byAsset {
		pkgs := make([]string, 0, len(tasks))
		for _, t := range tasks {
			pkgs = append(pkgs, t.PackageName)
			_ = s.store.UpdatePatchTaskStatus(r.Context(), t.ID, "dispatched", "Dispatched declarative upgrade for "+t.PackageName)
		}
		payload := map[string]any{
			"campaign_id": id,
			"packages":    pkgs,
		}
		cmd, cerr := s.store.CreateCommand(r.Context(), assetID, "patch_packages", payload, "pending")
		if cerr == nil {
			_ = s.hub.SendCommand(assetID, cmd)
			dispatched++
		}
	}
	if dispatched == 0 {
		_ = s.store.UpdatePatchCampaignStatus(r.Context(), id, "completed", "No live tasks to dispatch")
	}
	updated, _ := s.store.GetPatchCampaign(r.Context(), id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAbortPatchCampaign(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	actor := actorName(r)
	if err := s.store.UpdatePatchCampaignStatus(r.Context(), id, "aborted", "Aborted by "+actor); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "patch.campaign_aborted", "patch_campaign", id, nil)
	c, _ := s.store.GetPatchCampaign(r.Context(), id)
	writeJSON(w, http.StatusOK, c)
}

// --- Ed25519-Signed Audit Evidence ZIP ---

func (s *Server) handleExportEvidenceZIP(w http.ResponseWriter, r *http.Request) {
	assets, _ := s.store.ListAssets(r.Context())
	findings, _ := s.store.ListFindings(r.Context(), "", "", false, "", "")
	auditLogs, _ := s.store.ListAuditLogs(r.Context(), 500)
	itemsByAsset, _ := s.store.ListAllInventoryByAsset(r.Context())
	exList, _ := s.store.ListPolicyExceptions(r.Context())

	findingsByAsset := make(map[string][]models.Finding)
	for _, f := range findings {
		findingsByAsset[f.AssetID] = append(findingsByAsset[f.AssetID], f)
	}
	exByAsset := make(map[string]map[string]models.PolicyException)
	for _, ex := range exList {
		if exByAsset[ex.AssetID] == nil {
			exByAsset[ex.AssetID] = make(map[string]models.PolicyException)
		}
		exByAsset[ex.AssetID][ex.CheckID] = ex
	}
	now := time.Now().UTC()
	var postureChecks []models.PostureCheckResult
	for _, a := range assets {
		postureChecks = append(postureChecks, posture.EvaluateAsset(a, itemsByAsset[a.ID], findingsByAsset[a.ID], exByAsset[a.ID], now)...)
	}

	actor := actorName(r)
	zipBytes, err := evidence.BuildSignedEvidenceZIP(evidence.BundleInput{
		GeneratedBy: actor,
		Assets:      assets,
		Findings:    findings,
		Posture:     postureChecks,
		AuditLogs:   auditLogs,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AppendAudit(r.Context(), "user", actor, "evidence.zip_exported", "evidence", "bundle", map[string]any{
		"assets":   len(assets),
		"findings": len(findings),
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="patchguard-evidence-`+time.Now().UTC().Format("20060102-150405")+`.zip"`)
	_, _ = w.Write(zipBytes)
}

func actorName(r *http.Request) string {
	return currentUsername(r)
}
