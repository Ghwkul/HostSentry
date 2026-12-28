package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patchguard/patchguard/internal/agent"
	"github.com/patchguard/patchguard/internal/models"
)

func main() {
	var (
		serverURL        = flag.String("server", envOrDefault("PATCHGUARD_SERVER", ""), "Central server URL (saved on initial install; pass again to change)")
		enrollToken      = flag.String("enroll-token", envOrDefault("PATCHGUARD_ENROLL_TOKEN", ""), "Enrollment token issued by dashboard")
		statePath        = flag.String("state", envOrDefault("PATCHGUARD_STATE", defaultStatePath()), "Path to persisted agent identity state")
		interval         = flag.Duration("interval", envDuration("PATCHGUARD_INTERVAL", 5*time.Minute), "Scheduled inventory delta scan interval")
		heartbeat        = flag.Duration("heartbeat", envDuration("PATCHGUARD_HEARTBEAT", 60*time.Second), "Continuous heartbeat interval")
		once             = flag.Bool("once", false, "Run a single full inventory scan and exit")
		scanPaths        = flag.String("scan-paths", envOrDefault("PATCHGUARD_SCAN_PATHS", ""), "Comma-separated app directories to scan (overrides whole-drive deep scan)")
		deepScan         = flag.Bool("deep-scan", envBoolDefault("PATCHGUARD_DEEP_SCAN", true), "Scan all local fixed drives (Windows) or / (Unix) on startup/scan_now")
		maxFiles         = flag.Int("max-files", envInt("PATCHGUARD_MAX_FILES", 100000), "Maximum files inspected during app/SBOM scan")
		insecure         = flag.Bool("insecure", envBool("PATCHGUARD_INSECURE"), "Skip TLS certificate verification (lab/self-signed only)")
		installService   = flag.Bool("install-service", false, "Install and start auto-start boot service/task for this OS")
		uninstallService = flag.Bool("uninstall-service", false, "Stop and remove the auto-start boot service/task")
		showVersion      = flag.Bool("version", false, "Print agent version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("patchguard-agent %s\n", agent.AgentVersion)
		return
	}

	if *uninstallService {
		if err := agent.UninstallBootService(); err != nil {
			log.Fatalf("[service] uninstall failed: %v", err)
		}
		log.Printf("[service] PatchGuard auto-start service uninstalled")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := agent.LoadState(*statePath)
	if err != nil {
		log.Fatalf("[agent] failed to load state: %v", err)
	}

	resolvedServer := strings.TrimSpace(*serverURL)
	if resolvedServer != "" {
		st.SetServerURL(resolvedServer)
	} else if saved := st.GetServerURL(); saved != "" {
		resolvedServer = saved
	} else {
		resolvedServer = "http://localhost:8080"
	}

	client := agent.NewClient(resolvedServer, *insecure)
	osInfo := agent.CollectSystemContext()
	agentID, assetID, token, fp := st.Snapshot()

	// Enroll if no token persisted or a fresh enrollment token was supplied.
	if token == "" || *enrollToken != "" {
		if *enrollToken == "" {
			log.Fatalf("[agent] no saved token in %s and --enroll-token not provided", *statePath)
		}
		if err := enrollWithRetry(ctx, client, st, *statePath, *enrollToken, agentID, fp, osInfo); err != nil {
			log.Fatalf("[agent] enrollment failed: %v", err)
		}
		agentID, assetID, token, fp = st.Snapshot()
		log.Printf("[agent] enrolled successfully: asset_id=%s agent_id=%s host=%s server=%s", assetID, agentID, osInfo.Hostname, resolvedServer)
	} else {
		if resolvedServer != "" {
			_ = agent.SaveState(*statePath, st)
		}
		log.Printf("[agent] resuming identity: asset_id=%s agent_id=%s host=%s server=%s", assetID, agentID, osInfo.Hostname, resolvedServer)
	}
	client.SetToken(token)

	if *installService {
		if err := agent.InstallBootService(*statePath, interval.String()); err != nil {
			log.Fatalf("[service] install failed: %v", err)
		}
		log.Printf("[service] PatchGuard auto-start service installed & started (state=%s, server=%s)", *statePath, resolvedServer)
		return
	}

	var scanMu sync.Mutex
	runScan := func(forceFull bool, reason string) {
		if !scanMu.TryLock() {
			log.Printf("[scan] skipping (%s): scan already in progress", reason)
			return
		}
		defer scanMu.Unlock()

		info := agent.CollectSystemContext()
		log.Printf("[scan] starting (%s) full=%v os=%s/%s", reason, forceFull, info.Distro, info.DistroRelease)

		sendScope := func(scope string, items []models.InventoryItem, status string) {
			report, changed := agent.BuildReport(st, scope, info, items, status, forceFull)
			if !changed {
				log.Printf("[scan] scope=%s unchanged (%d items, hash=%s)", scope, len(items), shortHash(report.ResultHash))
				return
			}
			if err := client.SendInventory(ctx, report); err != nil {
				log.Printf("[scan] scope=%s upload failed: %v", scope, err)
				return
			}
			st.CommitScope(scope, report.Seq, report.ResultHash)
			if err := agent.SaveState(*statePath, st); err != nil {
				log.Printf("[agent] warning: failed saving state: %v", err)
			}
			log.Printf("[scan] scope=%s uploaded seq=%d mode=%s items=%d status=%s hash=%s",
				scope, report.Seq, report.DeltaMode, len(items), status, shortHash(report.ResultHash))
		}

		pkgs, pkgStatus := agent.CollectPackages()
		sendScope("os_pkg", pkgs, pkgStatus)

		if hfs, hfStatus := agent.CollectHotfixes(); len(hfs) > 0 {
			sendScope("hotfixes", hfs, hfStatus)
		}

		svcs, svcStatus := agent.CollectServices()
		sendScope("services", svcs, svcStatus)

		netItems, netStatus := agent.CollectNetwork(info)
		if len(netItems) > 0 || forceFull {
			sendScope("network", netItems, netStatus)
		}

		procs, procStatus := agent.CollectProcesses()
		if len(procs) > 0 || forceFull {
			sendScope("processes", procs, procStatus)
		}

		var extraPaths []string
		for _, p := range strings.Split(*scanPaths, ",") {
			if p = strings.TrimSpace(p); p != "" {
				extraPaths = append(extraPaths, p)
			}
		}
		apps, appStatus := agent.CollectAppDepsWithOptions(agent.AppScanOptions{
			CustomPaths: extraPaths,
			DeepScan:    *deepScan && forceFull,
			MaxFiles:    *maxFiles,
			MaxItems:    25000,
		})
		if len(apps) > 0 || forceFull {
			sendScope("app_deps", apps, appStatus)
		}
	}

	handleCommand := func(cmd models.AgentCommand) {
		switch strings.ToLower(cmd.Type) {
		case "scan_now", "resync":
			runScan(true, "command:"+cmd.Type)
		case "patch_packages":
			log.Printf("[cmd] executing declarative patch_packages id=%s", cmd.ID)
			agent.ExecuteDeclarativePatch(ctx, cmd.Payload)
			runScan(true, "post_patch:"+cmd.ID)
		default:
			log.Printf("[cmd] ignoring unsupported command type=%q", cmd.Type)
		}
	}

	if *once {
		runScan(true, "once")
		return
	}

	// Initial full inventory upload on startup.
	runScan(true, "startup")

	// Mode 1: Continuous outbound WebSocket stream for live presence + on-demand Scan Now.
	go client.RunControlStream(ctx, handleCommand)

	// Mode 1b: Periodic HTTP heartbeat fallback (updates last_seen and drains queued commands).
	hbTicker := time.NewTicker(*heartbeat)
	defer hbTicker.Stop()

	// Mode 2: Scheduled per-scope hash-delta scan.
	scanTicker := time.NewTicker(*interval)
	defer scanTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[agent] shutting down cleanly")
			return
		case <-hbTicker.C:
			info := agent.CollectSystemContext()
			aID, asID, _, fingerprint := st.Snapshot()
			cmds, err := client.Heartbeat(ctx, aID, asID, fingerprint, info)
			if err != nil {
				log.Printf("[heartbeat] failed: %v", err)
				continue
			}
			for _, cmd := range cmds {
				go handleCommand(cmd)
			}
		case <-scanTicker.C:
			runScan(false, "scheduled")
		}
	}
}

func enrollWithRetry(
	ctx context.Context,
	client *agent.Client,
	st *agent.State,
	statePath, enrollToken, agentID, fp string,
	osInfo models.AssetContext,
) error {
	backoff := 2 * time.Second
	const maxAttempts = 10
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := client.Enroll(ctx, enrollToken, agentID, fp, osInfo)
		if err == nil {
			st.SetEnrollment(resp.AssetID, resp.AgentID, resp.AgentToken)
			return agent.SaveState(statePath, st)
		}
		lastErr = err
		log.Printf("[enroll] attempt %d/%d failed: %v (retrying in %s)", attempt, maxAttempts, err, backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
	return lastErr
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func defaultStatePath() string {
	exe, err := os.Executable()
	if err != nil {
		return "agent_state.json"
	}
	return filepath.Join(filepath.Dir(exe), "agent_state.json")
}

func envBoolDefault(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes"
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}
