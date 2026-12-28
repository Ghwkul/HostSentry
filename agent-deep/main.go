package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	var (
		serverURL      = flag.String("server", envOrDefault("PATCHGUARD_SERVER", "http://localhost:8080"), "Central server URL (http:// or https://, any port)")
		enrollToken    = flag.String("enroll-token", envOrDefault("PATCHGUARD_ENROLL_TOKEN", ""), "Enrollment token issued by dashboard")
		statePath      = flag.String("state", envOrDefault("PATCHGUARD_STATE", "agent_state.json"), "Path to persisted agent identity state (compatible with Option A)")
		interval       = flag.Duration("interval", envDuration("PATCHGUARD_INTERVAL", 15*time.Minute), "Scheduled inventory delta scan interval")
		heartbeat      = flag.Duration("heartbeat", envDuration("PATCHGUARD_HEARTBEAT", 60*time.Second), "Continuous heartbeat interval")
		once           = flag.Bool("once", false, "Run a single full deep inventory scan and exit")
		scanPaths      = flag.String("scan-paths", envOrDefault("PATCHGUARD_SCAN_PATHS", ""), "Comma-separated target directories (defaults to all local drives / root)")
		syftBin        = flag.String("syft-bin", envOrDefault("PATCHGUARD_SYFT_BIN", ""), "Explicit path to Anchore Syft binary")
		noSyftFallback = flag.Bool("no-syft-fallback", false, "Fail SBOM scope instead of falling back to built-in multi-ecosystem scanner if Syft is missing")
		maxItems       = flag.Int("max-items", 50000, "Maximum SBOM/dependency items reported per scan")
		maxFiles       = flag.Int("max-files", 100000, "Maximum files walked when using built-in fallback scanner")
		insecure       = flag.Bool("insecure", envBool("PATCHGUARD_INSECURE"), "Skip TLS certificate verification (lab/self-signed only)")
		showVersion    = flag.Bool("version", false, "Print agent version and Syft detection status")
	)
	flag.Parse()

	if *showVersion {
		syftPath, found := FindSyftBinary(*syftBin)
		if found {
			fmt.Printf("patchguard-agent-deep %s (syft=%s)\n", AgentVersion, syftPath)
		} else {
			fmt.Printf("patchguard-agent-deep %s (syft=not-found, fallback=enabled)\n", AgentVersion)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := LoadState(*statePath)
	if err != nil {
		log.Fatalf("[agent-deep] failed to load state: %v", err)
	}

	client := NewClient(*serverURL, *insecure)
	osInfo := CollectSystemContext()
	agentID, assetID, token, fp := st.Snapshot()

	if token == "" || *enrollToken != "" {
		if *enrollToken == "" {
			log.Fatalf("[agent-deep] no saved token in %s and --enroll-token not provided", *statePath)
		}
		if err := enrollWithRetry(ctx, client, st, *statePath, *enrollToken, agentID, fp, osInfo); err != nil {
			log.Fatalf("[agent-deep] enrollment failed: %v", err)
		}
		agentID, assetID, token, fp = st.Snapshot()
		log.Printf("[agent-deep] enrolled successfully: asset_id=%s agent_id=%s host=%s", assetID, agentID, osInfo.Hostname)
	} else {
		log.Printf("[agent-deep] resuming identity: asset_id=%s agent_id=%s host=%s", assetID, agentID, osInfo.Hostname)
	}
	client.SetToken(token)

	resolvedSyft, hasSyft := FindSyftBinary(*syftBin)
	if hasSyft {
		log.Printf("[agent-deep] Syft engine detected at %s (30+ ecosystems enabled)", resolvedSyft)
	} else {
		log.Printf("[agent-deep] Syft binary not found — fallback multi-ecosystem scanner enabled (install Syft for full 30+ coverage)")
	}

	var scanMu sync.Mutex
	runScan := func(forceFull bool, reason string) {
		if !scanMu.TryLock() {
			log.Printf("[scan] skipping (%s): scan already in progress", reason)
			return
		}
		defer scanMu.Unlock()

		info := CollectSystemContext()
		log.Printf("[scan] starting (%s) full=%v os=%s/%s", reason, forceFull, info.Distro, info.DistroRelease)

		sendScope := func(scope string, items []InventoryItem, status string) {
			report, changed := BuildReport(st, scope, info, items, status, forceFull)
			if !changed {
				log.Printf("[scan] scope=%s unchanged (%d items, hash=%s)", scope, len(items), shortHash(report.ResultHash))
				return
			}
			if err := client.SendInventory(ctx, report); err != nil {
				log.Printf("[scan] scope=%s upload failed: %v", scope, err)
				return
			}
			st.CommitScope(scope, report.Seq, report.ResultHash)
			if err := SaveState(*statePath, st); err != nil {
				log.Printf("[agent-deep] warning: failed saving state: %v", err)
			}
			log.Printf("[scan] scope=%s uploaded seq=%d mode=%s items=%d status=%s hash=%s",
				scope, report.Seq, report.DeltaMode, len(items), status, shortHash(report.ResultHash))
		}

		pkgs, pkgStatus := CollectPackages()
		sendScope("os_pkg", pkgs, pkgStatus)

		hotfixes, hfStatus := CollectHotfixes()
		if len(hotfixes) > 0 {
			sendScope("hotfixes", hotfixes, hfStatus)
		}

		svcs, svcStatus := CollectServices()
		sendScope("services", svcs, svcStatus)

		procs, procStatus := CollectProcesses()
		if len(procs) > 0 || forceFull {
			sendScope("processes", procs, procStatus)
		}

		// Determine SBOM scan targets (--scan-paths takes precedence over all local drives).
		var targets []string
		for _, p := range strings.Split(*scanPaths, ",") {
			if p = strings.TrimSpace(p); p != "" {
				targets = append(targets, p)
			}
		}
		if len(targets) == 0 {
			targets = defaultScanRoots()
		}

		syftPath, ok := FindSyftBinary(*syftBin)
		if ok {
			log.Printf("[sbom] running Syft scan on %v", targets)
			sbomItems, sbomStatus, err := RunSyftScan(ctx, syftPath, targets, *maxItems)
			if err != nil {
				log.Printf("[sbom] syft warning: %v", err)
			}
			if len(sbomItems) > 0 || !*noSyftFallback || sbomStatus == "ok" {
				sendScope("sbom", sbomItems, sbomStatus)
			}
			if sbomStatus == "failed" && !*noSyftFallback {
				log.Printf("[sbom] falling back to built-in multi-ecosystem scanner")
				fbItems, fbStatus := RunFallbackAppScan(targets, *maxFiles, *maxItems)
				sendScope("app_deps", fbItems, fbStatus)
			}
		} else if !*noSyftFallback {
			log.Printf("[sbom] running built-in fallback deep scanner on %v", targets)
			fbItems, fbStatus := RunFallbackAppScan(targets, *maxFiles, *maxItems)
			sendScope("app_deps", fbItems, fbStatus)
		} else {
			log.Printf("[sbom] skipping SBOM scope: Syft not found and --no-syft-fallback set")
			sendScope("sbom", nil, "failed")
		}
	}

	handleCommand := func(cmd AgentCommand) {
		switch strings.ToLower(cmd.Type) {
		case "scan_now", "resync":
			runScan(true, "command:"+cmd.Type)
		default:
			log.Printf("[cmd] ignoring unsupported command type=%q", cmd.Type)
		}
	}

	if *once {
		runScan(true, "once")
		return
	}

	runScan(true, "startup")

	go client.RunControlStream(ctx, handleCommand)

	hbTicker := time.NewTicker(*heartbeat)
	defer hbTicker.Stop()

	scanTicker := time.NewTicker(*interval)
	defer scanTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[agent-deep] shutting down cleanly")
			return
		case <-hbTicker.C:
			info := CollectSystemContext()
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
	client *Client,
	st *State,
	statePath, enrollToken, agentID, fp string,
	osInfo AssetContext,
) error {
	backoff := 2 * time.Second
	const maxAttempts = 10
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := client.Enroll(ctx, enrollToken, agentID, fp, osInfo)
		if err == nil {
			st.SetEnrollment(resp.AssetID, resp.AgentID, resp.AgentToken)
			return SaveState(statePath, st)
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
