package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/patchguard/patchguard/internal/api"
	"github.com/patchguard/patchguard/internal/auth"
	"github.com/patchguard/patchguard/internal/config"
	"github.com/patchguard/patchguard/internal/cve"
	"github.com/patchguard/patchguard/internal/store"
)

func main() {
	cfg := config.Load()
	if cfg.AppSecretKey == "" {
		log.Println("[warn] APP_SECRET_KEY is unset — saving encrypted SMTP passwords will be blocked until configured")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Retry DB connection on startup to handle container orchestration ordering cleanly.
	var st *store.Store
	var err error
	for attempt := 1; attempt <= 20; attempt++ {
		st, err = store.New(ctx, cfg.DatabaseURL)
		if err == nil {
			break
		}
		log.Printf("[startup] waiting for PostgreSQL (%d/20): %v", attempt, err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("[startup] failed to connect to PostgreSQL: %v", err)
	}
	defer st.Close()

	// Apply all SQL migrations in sorted order (001_init.sql .. 004_wave1_enterprise.sql).
	migrationFiles, err := filepath.Glob(filepath.Join(cfg.MigrationsDir, "*.sql"))
	if err != nil || len(migrationFiles) == 0 {
		log.Fatalf("[startup] no migration files found in %s: %v", cfg.MigrationsDir, err)
	}
	sort.Strings(migrationFiles)
	for _, mf := range migrationFiles {
		if err := st.ApplyMigration(ctx, mf); err != nil {
			log.Fatalf("[startup] failed to apply migration %s: %v", mf, err)
		}
		log.Printf("[startup] migration ready: %s", filepath.Base(mf))
	}

	// Bootstrap initial admin user strictly from environment variables (never hardcoded!).
	if userCount, cerr := st.CountUsers(ctx); cerr == nil && userCount == 0 {
		if cfg.BootstrapAdminUser != "" && cfg.BootstrapAdminPassword != "" {
			pwHash, herr := auth.HashPassword(cfg.BootstrapAdminPassword)
			if herr != nil {
				log.Printf("[startup] warning: BOOTSTRAP_ADMIN_PASSWORD rejected: %v", herr)
			} else if u, uerr := st.CreateUser(ctx, cfg.BootstrapAdminUser, cfg.BootstrapAdminEmail, "Platform Administrator", pwHash, "admin"); uerr != nil {
				log.Printf("[startup] warning: failed to bootstrap admin user: %v", uerr)
			} else {
				log.Printf("[startup] bootstrapped initial admin user: %s (%s)", u.Username, u.Role)
				st.AppendAudit(ctx, "system", "startup", "user.bootstrapped", "user", u.ID, map[string]any{
					"username": u.Username,
					"role":     u.Role,
				})
			}
		} else {
			log.Println("[warn] no users exist and BOOTSTRAP_ADMIN_USER/BOOTSTRAP_ADMIN_PASSWORD are unset!")
		}
	}

	// Seed realistic built-in advisories immediately so offline demos detect real vulnerabilities.
	seeds := cve.SeedBuiltInAdvisories()
	seeded, err := st.UpsertAdvisories(ctx, seeds)
	if err != nil {
		log.Printf("[startup] warning seeding built-in advisories: %v", err)
	} else {
		log.Printf("[startup] seeded %d built-in advisories", seeded)
	}

	if cfg.BootstrapEnrollToken != "" {
		if err := st.EnsureBootstrapToken(ctx, cfg.BootstrapEnrollToken); err != nil {
			log.Printf("[startup] warning creating bootstrap token: %v", err)
		} else {
			log.Println("[startup] bootstrap enrollment token ready")
		}
	}

	hub := api.NewAgentHub()
	sse := api.NewSSEBroker()
	srv := api.NewServer(cfg, st, hub, sse)

	// Record initial startup feed sync run so Automation console & Feed Age banner are accurate.
	go func() {
		advs, newF, serr := srv.RunScheduledFeedSync(ctx)
		if serr != nil {
			log.Printf("[feed-sync] startup sync error: %v", serr)
		} else {
			log.Printf("[feed-sync] startup sync completed: %d advisories, %d new findings", advs, newF)
		}
	}()

	// Periodic OSS feed sync loop (gracefully falls back offline).
	go func() {
		ticker := time.NewTicker(cfg.FeedSyncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				advs, newF, serr := srv.RunScheduledFeedSync(ctx)
				if serr != nil {
					log.Printf("[feed-sync] error: %v", serr)
				} else {
					log.Printf("[feed-sync] completed: %d advisories, %d new findings", advs, newF)
				}
			}
		}
	}()

	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[startup] PatchGuard server listening on :%s", cfg.Port)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[server] listen error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("[shutdown] shutting down gracefully...")
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
}
