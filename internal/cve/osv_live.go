package cve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

const (
	osvQueryBatchURL = "https://api.osv.dev/v1/querybatch"
	osvVulnDetailURL = "https://api.osv.dev/v1/vulns/"
	firstEPSSURL     = "https://api.first.org/data/v1/epss?cve="
	maxOSVDetailFetch = 60
)

type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Version string     `json:"version,omitempty"`
	Package osvPackage `json:"package"`
}

type osvPackage struct {
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnDetail struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	Affected         []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type osvQueryTarget struct {
	Item  models.InventoryItem
	Asset models.Asset
	Query osvQuery
}

// SyncOSVForItems queries OSV.dev's free batch API for the actual packages installed
// across the fleet, fetches full advisory details + FIRST EPSS scores, and returns
// normalized Advisories ready for PostgreSQL upsert and local matching.
// Gracefully returns nil if offline or rate-limited.
func SyncOSVForItems(ctx context.Context, assetsByID map[string]models.Asset, items []models.InventoryItem) []models.Advisory {
	targets := buildOSVTargets(assetsByID, items)
	if len(targets) == 0 {
		return nil
	}

	client := &http.Client{Timeout: 12 * time.Second}
	vulnToTarget := make(map[string]osvQueryTarget)

	// Query OSV in batches of 200.
	const batchSize = 200
	for start := 0; start < len(targets); start += batchSize {
		end := start + batchSize
		if end > len(targets) {
			end = len(targets)
		}
		chunk := targets[start:end]
		reqBody := osvBatchReq{Queries: make([]osvQuery, len(chunk))}
		for i, t := range chunk {
			reqBody.Queries[i] = t.Query
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvQueryBatchURL, bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "PatchGuard-OSVSync/1.0")

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[osv-sync] querybatch unavailable (skipping): %v", err)
			return nil
		}
		var br osvBatchResp
		decErr := json.NewDecoder(resp.Body).Decode(&br)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			log.Printf("[osv-sync] querybatch HTTP %d err=%v", resp.StatusCode, decErr)
			continue
		}

		for idx, res := range br.Results {
			if idx >= len(chunk) {
				break
			}
			for _, v := range res.Vulns {
				if v.ID == "" {
					continue
				}
				if _, exists := vulnToTarget[v.ID]; !exists {
					vulnToTarget[v.ID] = chunk[idx]
				}
			}
		}
	}

	if len(vulnToTarget) == 0 {
		return nil
	}

	// Fetch full OSV details concurrently (capped at maxOSVDetailFetch per sync).
	ids := make([]string, 0, len(vulnToTarget))
	for id := range vulnToTarget {
		ids = append(ids, id)
		if len(ids) >= maxOSVDetailFetch {
			break
		}
	}

	var (
		mu   sync.Mutex
		advs []models.Advisory
		cves []string
		wg   sync.WaitGroup
		sem  = make(chan struct{}, 8)
	)

	for _, id := range ids {
		wg.Add(1)
		go func(vulnID string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			det, err := fetchOSVVuln(ctx, client, vulnID)
			if err != nil {
				return
			}
			target := vulnToTarget[vulnID]
			converted := convertOSVToAdvisories(det, target)
			if len(converted) == 0 {
				return
			}
			mu.Lock()
			for _, a := range converted {
				advs = append(advs, a)
				if strings.HasPrefix(strings.ToUpper(a.VulnID), "CVE-") {
					cves = append(cves, strings.ToUpper(a.VulnID))
				}
			}
			mu.Unlock()
		}(id)
	}
	wg.Wait()

	// Enrich live FIRST EPSS scores for discovered CVEs.
	if len(cves) > 0 {
		epssMap := fetchEPSSScores(ctx, client, cves)
		for i := range advs {
			if score, ok := epssMap[strings.ToUpper(advs[i].VulnID)]; ok {
				advs[i].EPSSScore = score
			}
		}
	}

	log.Printf("[osv-sync] queried %d packages -> %d unique OSV IDs -> %d normalized advisories",
		len(targets), len(vulnToTarget), len(advs))
	return advs
}

func buildOSVTargets(assetsByID map[string]models.Asset, items []models.InventoryItem) []osvQueryTarget {
	var targets []osvQueryTarget
	seen := make(map[string]bool)

	for _, it := range items {
		switch strings.ToLower(it.ItemType) {
		case "service", "process", "network_interface", "dns", "system_info", "tls_cert", "kb":
			continue
		}
		ver := strings.TrimSpace(it.EVR)
		if ver == "" {
			ver = strings.TrimSpace(it.Version)
		}
		if ver == "" || strings.EqualFold(ver, "unknown") || strings.EqualFold(ver, "running") {
			continue
		}

		asset := assetsByID[it.AssetID]
		eco, pkgName := mapToOSVEcosystem(asset, it)
		if eco == "" || pkgName == "" {
			continue
		}

		dedup := eco + "|" + pkgName + "|" + ver
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		targets = append(targets, osvQueryTarget{
			Item:  it,
			Asset: asset,
			Query: osvQuery{
				Version: ver,
				Package: osvPackage{
					Ecosystem: eco,
					Name:      pkgName,
				},
			},
		})
	}
	return targets
}

func mapToOSVEcosystem(asset models.Asset, it models.InventoryItem) (string, string) {
	eco := strings.ToLower(strings.TrimSpace(it.Ecosystem))
	name := strings.TrimSpace(it.Name)
	src := strings.TrimSpace(it.SourcePkg)
	distro := strings.ToLower(strings.TrimSpace(asset.Distro))

	switch eco {
	case "maven":
		if strings.Contains(src, ":") && !strings.HasPrefix(src, ":") {
			return "Maven", src
		}
		if strings.HasPrefix(it.PURLBase, "pkg:maven/") {
			rest := strings.TrimPrefix(it.PURLBase, "pkg:maven/")
			if grp, art, ok := strings.Cut(rest, "/"); ok && grp != "" && art != "" {
				return "Maven", grp + ":" + art
			}
		}
		return "Maven", name
	case "npm":
		return "npm", name
	case "pypi":
		return "PyPI", name
	case "golang", "go":
		return "Go", name
	case "nuget":
		return "NuGet", name
	case "cargo", "crates.io":
		return "crates.io", name
	case "composer":
		return "Packagist", name
	case "gem", "rubygems":
		return "RubyGems", name
	case "deb", "dpkg":
		pkg := src
		if pkg == "" {
			pkg = name
		}
		if distro == "ubuntu" {
			return "Ubuntu", pkg
		}
		return "Debian", pkg
	case "apk":
		pkg := src
		if pkg == "" {
			pkg = name
		}
		return "Alpine", pkg
	case "rpm":
		pkg := src
		if pkg == "" {
			pkg = name
		}
		switch distro {
		case "rocky":
			return "Rocky Linux", pkg
		case "almalinux", "alma":
			return "AlmaLinux", pkg
		default:
			return "Red Hat", pkg
		}
	}
	return "", ""
}

func fetchOSVVuln(ctx context.Context, client *http.Client, vulnID string) (osvVulnDetail, error) {
	var det osvVulnDetail
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, osvVulnDetailURL+url.PathEscape(vulnID), nil)
	if err != nil {
		return det, err
	}
	req.Header.Set("User-Agent", "PatchGuard-OSVSync/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return det, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return det, fmt.Errorf("status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&det); err != nil {
		return det, err
	}
	return det, nil
}

func convertOSVToAdvisories(det osvVulnDetail, target osvQueryTarget) []models.Advisory {
	now := time.Now().UTC()
	vulnID := det.ID
	for _, al := range det.Aliases {
		if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
			vulnID = strings.ToUpper(al)
			break
		}
	}
	if vulnID == "" {
		return nil
	}

	summary := strings.TrimSpace(det.Summary)
	if summary == "" {
		summary = strings.TrimSpace(det.Details)
	}
	if len(summary) > 360 {
		summary = summary[:357] + "..."
	}

	cvss, sev := extractOSVSeverity(det)
	pub := now
	if t, err := time.Parse(time.RFC3339, det.Published); err == nil {
		pub = t.UTC()
	}

	var out []models.Advisory
	for _, aff := range det.Affected {
		pkgName := target.Item.Name
		if pkgName == "" {
			pkgName = aff.Package.Name
		}
		if aff.Package.Name != "" && target.Query.Package.Name != "" &&
			!strings.EqualFold(aff.Package.Name, target.Query.Package.Name) &&
			!strings.EqualFold(aff.Package.Name, target.Item.SourcePkg) &&
			!strings.EqualFold(aff.Package.Name, target.Item.Name) {
			continue
		}

		var rangeParts []string
		var fixedVer string
		for _, r := range aff.Ranges {
			var intro string
			for _, ev := range r.Events {
				if ev.Introduced != "" && ev.Introduced != "0" {
					intro = ev.Introduced
				}
				if ev.Fixed != "" {
					if fixedVer == "" {
						fixedVer = ev.Fixed
					}
					if intro != "" {
						rangeParts = append(rangeParts, ">="+intro+" <"+ev.Fixed)
					} else {
						rangeParts = append(rangeParts, "<"+ev.Fixed)
					}
					intro = ""
				} else if ev.LastAffected != "" {
					if intro != "" {
						rangeParts = append(rangeParts, ">="+intro+" <="+ev.LastAffected)
					} else {
						rangeParts = append(rangeParts, "<="+ev.LastAffected)
					}
					intro = ""
				}
			}
		}

		affectedRange := strings.Join(rangeParts, " || ")
		if affectedRange == "" && fixedVer == "" {
			// If OSV matched this exact installed version without explicit range events,
			// bind to the exact installed version so it still flags cleanly without false positives.
			affectedRange = "=" + strings.TrimSpace(target.Query.Version)
		}

		scheme := inferScheme(target.Asset, target.Item)
		if target.Item.Ecosystem == "maven" || target.Item.Ecosystem == "npm" || target.Item.Ecosystem == "pypi" {
			scheme = "semver"
		}

		var cvssVector string
		for _, s := range det.Severity {
			if s.Score != "" {
				cvssVector = s.Score
				break
			}
		}
		var refs []string
		for _, r := range det.References {
			if r.URL != "" && len(refs) < 8 {
				refs = append(refs, r.URL)
			}
		}
		adv := models.Advisory{
			ID:            deterministicUUID("adv-osv", vulnID, target.Item.Ecosystem, target.Asset.Distro, target.Asset.DistroRelease, pkgName),
			VulnID:        vulnID,
			Source:        "osv-live",
			Ecosystem:     target.Item.Ecosystem,
			Distro:        osvDistroFromEcosystem(aff.Package.Ecosystem, target.Asset.Distro),
			DistroRelease: osvReleaseFromEcosystem(aff.Package.Ecosystem, target.Asset.DistroRelease),
			PackageName:   pkgName,
			SourcePkg:     target.Item.SourcePkg,
			PURLBase:      target.Item.PURLBase,
			VersionScheme: scheme,
			AffectedRange: affectedRange,
			FixedVersion:  fixedVer,
			CVSSScore:     cvss,
			CVSSVector:    cvssVector,
			EPSSScore:     0.15,
			Severity:      sev,
			Summary:       summary,
			Description:   strings.TrimSpace(det.Details),
			Aliases:       det.Aliases,
			References:    refs,
			PublishedAt:   pub,
			ModifiedAt:    now,
			Status:        "active",
		}
		EnrichAdvisoryDefaults(&adv)
		out = append(out, adv)
	}

	return out
}

func osvDistroFromEcosystem(osvEco, assetDistro string) string {
	lower := strings.ToLower(osvEco)
	switch {
	case strings.HasPrefix(lower, "ubuntu"):
		return "ubuntu"
	case strings.HasPrefix(lower, "debian"):
		return "debian"
	case strings.HasPrefix(lower, "alpine"):
		return "alpine"
	case strings.HasPrefix(lower, "red hat"):
		return "rhel"
	case strings.HasPrefix(lower, "rocky"):
		return "rocky"
	case strings.HasPrefix(lower, "alma"):
		return "almalinux"
	default:
		return ""
	}
}

func osvReleaseFromEcosystem(osvEco, assetRel string) string {
	if _, rel, ok := strings.Cut(osvEco, ":"); ok {
		rel = strings.TrimSpace(rel)
		if rel != "" && !strings.EqualFold(rel, "edge") {
			return strings.TrimPrefix(rel, "v")
		}
	}
	return ""
}

func extractOSVSeverity(det osvVulnDetail) (float64, string) {
	if det.DatabaseSpecific != nil {
		if raw, ok := det.DatabaseSpecific["severity"].(string); ok {
			switch strings.ToLower(raw) {
			case "critical":
				return 9.2, "critical"
			case "high":
				return 7.8, "high"
			case "moderate", "medium":
				return 5.5, "medium"
			case "low":
				return 3.1, "low"
			}
		}
	}
	return 7.5, "high"
}

func fetchEPSSScores(ctx context.Context, client *http.Client, cves []string) map[string]float64 {
	out := make(map[string]float64)
	seen := make(map[string]bool)
	var unique []string
	for _, c := range cves {
		if !seen[c] {
			seen[c] = true
			unique = append(unique, c)
		}
		if len(unique) >= 40 {
			break
		}
	}
	if len(unique) == 0 {
		return out
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firstEPSSURL+url.QueryEscape(strings.Join(unique, ",")), nil)
	if err != nil {
		return out
	}
	req.Header.Set("User-Agent", "PatchGuard-EPSS/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	var payload struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return out
	}
	for _, d := range payload.Data {
		if f, err := strconv.ParseFloat(d.EPSS, 64); err == nil {
			out[strings.ToUpper(d.CVE)] = f
		}
	}
	return out
}
