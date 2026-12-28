package posture

import (
	"fmt"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

const StalenessThreshold = 36 * time.Hour

// EvaluateAsset computes 8 typed read-only compliance checks for an asset.
// If last_seen_at > 36h ago (or nil), checks flip to 'unknown' (never falsely green).
func EvaluateAsset(asset models.Asset, items []models.InventoryItem, findings []models.Finding, exceptions map[string]models.PolicyException, now time.Time) []models.PostureCheckResult {
	stale := asset.LastSeenAt == nil || now.Sub(*asset.LastSeenAt) > StalenessThreshold

	mk := func(id, title, cat, status, detail string) models.PostureCheckResult {
		if ex, ok := exceptions[id]; ok && ex.ExpiresAt.After(now) {
			exp := ex.ExpiresAt
			return models.PostureCheckResult{
				CheckID:     id,
				Title:       title,
				Category:    cat,
				AssetID:     asset.ID,
				Hostname:    asset.Hostname,
				Status:      "excepted",
				Detail:      fmt.Sprintf("Exception approved by %s until %s (%s)", ex.ApprovedBy, exp.Format("2006-01-02"), ex.Reason),
				LastSeenAt:  asset.LastSeenAt,
				ExceptedTil: &exp,
			}
		}
		if stale && id != "agent_freshness" {
			return models.PostureCheckResult{
				CheckID:    id,
				Title:      title,
				Category:   cat,
				AssetID:    asset.ID,
				Hostname:   asset.Hostname,
				Status:     "unknown",
				Detail:     "Telemetry older than 36h — check marked Unknown",
				LastSeenAt: asset.LastSeenAt,
			}
		}
		return models.PostureCheckResult{
			CheckID:    id,
			Title:      title,
			Category:   cat,
			AssetID:    asset.ID,
			Hostname:   asset.Hostname,
			Status:     status,
			Detail:     detail,
			LastSeenAt: asset.LastSeenAt,
		}
	}

	results := make([]models.PostureCheckResult, 0, 8)

	// 1. Agent / Scan Freshness (<36h)
	if stale {
		results = append(results, mk("agent_freshness", "Telemetry Freshness (<36h)", "Visibility", "fail", "No heartbeat or scan within the last 36 hours"))
	} else {
		results = append(results, mk("agent_freshness", "Telemetry Freshness (<36h)", "Visibility", "pass", "Endpoint checked in within 36 hours"))
	}

	// 2. Pending Reboot Clear
	if asset.PendingReboot {
		results = append(results, mk("pending_reboot", "No Pending Reboot", "Patch Hygiene", "fail", "Host has a pending kernel or OS patch reboot"))
	} else {
		results = append(results, mk("pending_reboot", "No Pending Reboot", "Patch Hygiene", "pass", "No pending reboot flag detected"))
	}

	// 3. Zero Open Critical / KEV Findings
	openCritKev := 0
	for _, f := range findings {
		if strings.EqualFold(f.State, "open") && (f.IsKEV || strings.EqualFold(f.Severity, "critical")) {
			openCritKev++
		}
	}
	if openCritKev > 0 {
		results = append(results, mk("no_critical_kev", "Zero Open Critical / CISA KEV CVEs", "Vulnerability", "fail", fmt.Sprintf("%d open critical/KEV finding(s) require remediation", openCritKev)))
	} else {
		results = append(results, mk("no_critical_kev", "Zero Open Critical / CISA KEV CVEs", "Vulnerability", "pass", "No open critical or CISA KEV findings"))
	}

	// 4. TLS Certificate Validity (>30 days)
	tlsFail := ""
	tlsCount := 0
	for _, it := range items {
		if it.ItemType != "tls_cert" {
			continue
		}
		tlsCount++
		if it.Metadata != nil {
			if days, ok := it.Metadata["days_remaining"].(float64); ok && days < 30 {
				tlsFail = fmt.Sprintf("Certificate %s expires in %.0f days", it.Name, days)
			}
		}
	}
	if tlsFail != "" {
		results = append(results, mk("tls_cert_valid", "TLS Certificates > 30 Days", "Cryptography", "fail", tlsFail))
	} else if tlsCount > 0 {
		results = append(results, mk("tls_cert_valid", "TLS Certificates > 30 Days", "Cryptography", "pass", fmt.Sprintf("%d inspected TLS certificate(s) valid > 30d", tlsCount)))
	} else {
		results = append(results, mk("tls_cert_valid", "TLS Certificates > 30 Days", "Cryptography", "pass", "No expiring local TLS listeners detected"))
	}

	// 5. Firewall / Security Service Running
	fwFound := false
	for _, it := range items {
		if it.ItemType != "service" {
			continue
		}
		n := strings.ToLower(it.Name)
		if strings.Contains(n, "ufw") || strings.Contains(n, "firewalld") || strings.Contains(n, "iptables") || strings.Contains(n, "mpssvc") || strings.Contains(n, "defender") || strings.Contains(n, "pf") {
			fwFound = true
			break
		}
	}
	if fwFound {
		results = append(results, mk("host_firewall", "Host Firewall / Endpoint Protection Service", "Network", "pass", "Host firewall or endpoint protection service present"))
	} else {
		results = append(results, mk("host_firewall", "Host Firewall / Endpoint Protection Service", "Network", "unknown", "No recognized firewall service observed in service inventory"))
	}

	// 6. Time Synchronization Service (chrony / ntpd / w32time)
	timeFound := false
	for _, it := range items {
		if it.ItemType != "service" {
			continue
		}
		n := strings.ToLower(it.Name)
		if strings.Contains(n, "chrony") || strings.Contains(n, "ntpd") || strings.Contains(n, "timesyncd") || strings.Contains(n, "w32time") {
			timeFound = true
			break
		}
	}
	if timeFound {
		results = append(results, mk("clock_sync", "Clock Synchronization (NTP/Chrony)", "Auditability", "pass", "Time sync service detected for accurate audit logs"))
	} else {
		results = append(results, mk("clock_sync", "Clock Synchronization (NTP/Chrony)", "Auditability", "unknown", "No NTP/Chrony/W32Time service detected in inventory"))
	}

	// 7. No Running Stale Binaries
	staleProc := 0
	for _, it := range items {
		if it.RunningStale {
			staleProc++
		}
	}
	if staleProc > 0 {
		results = append(results, mk("no_stale_procs", "No Stale Running Processes", "Runtime", "fail", fmt.Sprintf("%d running process(es) still using replaced libraries", staleProc)))
	} else {
		results = append(results, mk("no_stale_procs", "No Stale Running Processes", "Runtime", "pass", "No processes holding deleted/upgraded libraries"))
	}

	// 8. Package Inventory Coverage
	pkgCount := 0
	for _, it := range items {
		if it.CollectorScope == "os_pkg" || it.CollectorScope == "hotfixes" {
			pkgCount++
		}
	}
	if pkgCount > 0 {
		results = append(results, mk("inventory_coverage", "OS Package Inventory Coverage", "Visibility", "pass", fmt.Sprintf("%d OS packages/hotfixes indexed", pkgCount)))
	} else {
		results = append(results, mk("inventory_coverage", "OS Package Inventory Coverage", "Visibility", "fail", "No OS package inventory collected yet"))
	}

	return results
}
