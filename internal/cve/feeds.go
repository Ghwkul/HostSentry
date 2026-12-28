package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

const cisaKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
const maxLiveKEVImport = 25

type cisaKEVDocument struct {
	Title           string        `json:"title"`
	CatalogVersion  string        `json:"catalogVersion"`
	DateReleased    string        `json:"dateReleased"`
	Vulnerabilities []cisaKEVItem `json:"vulnerabilities"`
}

type cisaKEVItem struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

// SyncOSSFeeds fetches the live CISA Known Exploited Vulnerabilities (KEV) JSON feed
// and enriches the built-in seed catalog. If the host is offline, firewalled, or CISA
// returns a non-200 response, it gracefully falls back to the built-in seed catalog.
func SyncOSSFeeds(ctx context.Context) ([]models.Advisory, error) {
	seeds := SeedBuiltInAdvisories()

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cisaKEVFeedURL, nil)
	if err != nil {
		log.Printf("[cve-feeds] failed building CISA KEV request, using built-in seed: %v", err)
		return seeds, nil
	}
	req.Header.Set("User-Agent", "PatchGuard-FeedSync/1.0")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[cve-feeds] CISA KEV unavailable (offline fallback to %d seed advisories): %v", len(seeds), err)
		return seeds, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[cve-feeds] CISA KEV returned HTTP %d (fallback to %d seed advisories)", resp.StatusCode, len(seeds))
		return seeds, nil
	}

	var doc cisaKEVDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		log.Printf("[cve-feeds] failed decoding CISA KEV JSON (fallback to seed): %v", err)
		return seeds, nil
	}

	kevByCVE := make(map[string]cisaKEVItem, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id != "" {
			kevByCVE[id] = v
		}
	}

	now := time.Now().UTC()
	seenVuln := make(map[string]bool, len(seeds))
	for i := range seeds {
		vid := strings.ToUpper(strings.TrimSpace(seeds[i].VulnID))
		seenVuln[vid] = true
		if kev, ok := kevByCVE[vid]; ok {
			seeds[i].IsKEV = true
			if seeds[i].EPSSScore < 0.65 {
				seeds[i].EPSSScore = 0.65
			}
			if seeds[i].CVSSScore < 8.0 {
				seeds[i].Severity = "critical"
			}
			seeds[i].ModifiedAt = now
			if seeds[i].Summary == "" && kev.ShortDescription != "" {
				seeds[i].Summary = kev.ShortDescription
			}
		}
	}

	// Import up to maxLiveKEVImport newest CISA KEV entries not already represented in seed data.
	added := 0
	for i := len(doc.Vulnerabilities) - 1; i >= 0 && added < maxLiveKEVImport; i-- {
		v := doc.Vulnerabilities[i]
		vid := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if vid == "" || seenVuln[vid] {
			continue
		}
		seenVuln[vid] = true

		pkgName := normalizePackageToken(v.Product)
		if pkgName == "" {
			pkgName = normalizePackageToken(v.VendorProject)
		}
		pubDate := now
		if parsed, err := time.Parse("2006-01-02", v.DateAdded); err == nil {
			pubDate = parsed.UTC()
		}

		adv := models.Advisory{
			ID:             deterministicUUID("adv", vid, "cisa-kev", pkgName),
			VulnID:         vid,
			Source:         "cisa-kev",
			Ecosystem:      "generic",
			PackageName:    pkgName,
			SourcePkg:      pkgName,
			PURLBase:       fmt.Sprintf("pkg:generic/%s", pkgName),
			VersionScheme:  "generic",
			CVSSScore:      8.8,
			EPSSScore:      0.78,
			IsKEV:          true,
			Severity:       "critical",
			Summary:        strings.TrimSpace(v.ShortDescription),
			Description:    strings.TrimSpace(v.ShortDescription),
			Recommendation: strings.TrimSpace(v.RequiredAction),
			PublishedAt:    pubDate,
			ModifiedAt:     now,
			Status:         "active",
		}
		if adv.Summary == "" {
			adv.Summary = v.VulnerabilityName
		}
		EnrichAdvisoryDefaults(&adv)
		seeds = append(seeds, adv)
		added++
	}

	log.Printf("[cve-feeds] synced CISA KEV (%s): %d catalog entries, %d new advisories added (total=%d)",
		doc.CatalogVersion, len(doc.Vulnerabilities), added, len(seeds))
	return seeds, nil
}

func normalizePackageToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.ReplaceAll(s, "/", "-")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), "-_.")
}
