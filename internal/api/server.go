package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Router builds the chi HTTP router with CORS, logging, recovery, RBAC auth, and all Wave 1 routes.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(s.corsMiddleware)

	// Public endpoints
	r.Get("/api/v1/health", s.handleHealth)
	r.Get("/api/v1/branding", s.handleGetBranding)
	r.Post("/api/v1/auth/login", s.handleLogin)
	r.Post("/api/v1/auth/logout", s.handleLogout)

	// Authenticated Control-Plane / Dashboard REST + SSE API
	r.Route("/api/v1", func(ar chi.Router) {
		ar.Use(s.requireAuth)

		// Current user session
		ar.Get("/auth/me", s.handleMe)
		ar.Post("/auth/password", s.handleChangePassword)

		// Read-only views (all authenticated roles)
		ar.With(s.requirePerm("read")).Group(func(rr chi.Router) {
			rr.Get("/dashboard/summary", s.handleDashboardSummary)
			rr.Get("/assets", s.handleListAssets)
			rr.Get("/assets/{id}", s.handleGetAsset)
			rr.Get("/assets/{id}/inventory", s.handleAssetInventory)
			rr.Get("/assets/{id}/findings", s.handleAssetFindings)
			rr.Get("/inventory/search", s.handleGlobalInventorySearch)
			rr.Get("/agents/binaries", s.handleListAgentBinaries)
			rr.Get("/tokens", s.handleListTokens)
			rr.Get("/advisories", s.handleListAdvisories)
			rr.Get("/advisories/{id}", s.handleGetAdvisory)
			rr.Get("/findings", s.handleListFindings)
			rr.Get("/notifications", s.handleListNotifications)
			rr.Get("/audit", s.handleListAudit)
			rr.Get("/events", s.sse.ServeHTTP)

			// Wave 1 Quick Wins
			rr.Get("/packages", s.handleListPackages)
			rr.Get("/watchlist", s.handleListWatchlist)
			rr.Get("/attention", s.handleAttention)
			rr.Get("/automation/jobs", s.handleListAutomationJobs)

			// Wave 2 & 3 Enterprise VA & Patch Management
			rr.Get("/posture", s.handleGetPosture)
			rr.Get("/labels", s.handleListHostLabels)
			rr.Get("/repositories", s.handleListRepositories)
			rr.Get("/scanner/credentials", s.handleListScanCredentials)
			rr.Get("/scanner/targets", s.handleListScanTargets)
			rr.Get("/scanner/runs", s.handleListScanRuns)
			rr.Get("/patch/campaigns", s.handleListPatchCampaigns)
			rr.Get("/patch/campaigns/{id}", s.handleGetPatchCampaign)
		})

		// Reports & Evidence export (includes viewer!)
		ar.With(s.requirePerm("reports:export")).Group(func(er chi.Router) {
			er.Get("/reports/findings", s.handleExportFindingsReport)
			er.Get("/assets/{id}/report", s.handleExportAssetReport)
			er.Get("/reports/history", s.handleReportHistory)
			er.Get("/evidence/export", s.handleExportEvidenceZIP)
		})

		// Scans & automation execution
		ar.With(s.requirePerm("scans:run")).Group(func(sr chi.Router) {
			sr.Post("/assets/{id}/scan", s.handleScanAsset)
			sr.Post("/automation/jobs/{name}/run", s.handleRunAutomationJob)
			sr.Post("/scanner/targets/{id}/run", s.handleRunScanTarget)
		})

		// Threat-intel feed sync & simulate
		ar.With(s.requirePerm("sync:run")).Group(func(fr chi.Router) {
			fr.Post("/advisories/sync", s.handleSyncAdvisories)
			fr.Post("/advisories/simulate", s.handleSimulateAdvisory)
		})

		// Findings, alerts, watchlist, posture, scanner & patch campaigns
		ar.With(s.requirePerm("findings:write")).Group(func(wr chi.Router) {
			wr.Patch("/findings/{id}", s.handleUpdateFinding)
			wr.Post("/notifications/{id}/ack", s.handleAckNotification)
			wr.Post("/watchlist", s.handleAddWatchlist)
			wr.Delete("/watchlist/{id}", s.handleDeleteWatchlist)
			wr.Post("/posture/exceptions", s.handleCreatePolicyException)
			wr.Delete("/posture/exceptions/{id}", s.handleDeletePolicyException)
			wr.Post("/labels", s.handleCreateHostLabel)
			wr.Delete("/labels/{id}", s.handleDeleteHostLabel)
			wr.Post("/scanner/credentials", s.handleCreateScanCredential)
			wr.Delete("/scanner/credentials/{id}", s.handleDeleteScanCredential)
			wr.Post("/scanner/targets", s.handleCreateScanTarget)
			wr.Delete("/scanner/targets/{id}", s.handleDeleteScanTarget)
			wr.Post("/patch/campaigns", s.handleCreatePatchCampaign)
			wr.Post("/patch/campaigns/{id}/approve", s.handleApprovePatchCampaign)
			wr.Post("/patch/campaigns/{id}/run", s.handleRunPatchCampaign)
			wr.Post("/patch/campaigns/{id}/abort", s.handleAbortPatchCampaign)
		})

		// Asset deletion
		ar.With(s.requirePerm("assets:delete")).Delete("/assets/{id}", s.handleDeleteAsset)

		// Enrollment tokens management
		ar.With(s.requirePerm("tokens:manage")).Group(func(tr chi.Router) {
			tr.Post("/tokens", s.handleCreateToken)
			tr.Delete("/tokens/{id}", s.handleDeleteToken)
		})

		// Admin-only User Management
		ar.With(s.requirePerm("users:manage")).Group(func(ur chi.Router) {
			ur.Get("/users", s.handleListUsers)
			ur.Post("/users", s.handleCreateUser)
			ur.Patch("/users/{id}", s.handleUpdateUser)
			ur.Delete("/users/{id}", s.handleDeleteUser)
			ur.Post("/users/{id}/reset-password", s.handleResetUserPassword)
		})

		// Admin-only SMTP, Alert Rules, Deliveries & Branding CMS
		ar.With(s.requirePerm("settings:manage")).Group(func(cr chi.Router) {
			cr.Get("/settings/smtp", s.handleGetSMTP)
			cr.Put("/settings/smtp", s.handleSaveSMTP)
			cr.Post("/settings/smtp/test", s.handleTestSMTP)
			cr.Get("/alert-rules", s.handleListAlertRules)
			cr.Post("/alert-rules", s.handleCreateAlertRule)
			cr.Delete("/alert-rules/{id}", s.handleDeleteAlertRule)
			cr.Get("/deliveries", s.handleListDeliveries)
			cr.Put("/branding", s.handleSaveBranding)
		})
	})

	// Outbound-only Agent Gateway endpoints (unchanged agent bearer auth)
	r.Route("/agent/v1", func(gr chi.Router) {
		gr.Post("/enroll", s.handleAgentEnroll)
		gr.Post("/heartbeat", s.handleAgentHeartbeat)
		gr.Post("/inventory", s.handleAgentInventory)
		gr.Get("/stream", s.handleAgentStream)
	})

	return r
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	cfgOrigin := s.cfg.CORSOrigin
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqOrigin := r.Header.Get("Origin")
		if cfgOrigin == "" || cfgOrigin == "*" {
			if reqOrigin != "" {
				w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
		} else {
			w.Header().Set("Access-Control-Allow-Origin", cfgOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Token")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
