package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

// EnrichAdvisoryDefaults populates structured description, impact, recommendation,
// configurations, and reference links so every advisory has rich drill-down details.
func EnrichAdvisoryDefaults(adv *models.Advisory) {
	if adv == nil {
		return
	}
	if adv.Description == "" {
		adv.Description = adv.Summary
	}
	if adv.Impact == "" {
		kevNote := "No active CISA KEV exploitation flag recorded."
		if adv.IsKEV {
			kevNote = "CONFIRMED ACTIVE EXPLOITATION (listed in CISA Known Exploited Vulnerabilities catalog)."
		}
		adv.Impact = fmt.Sprintf(
			"Severity: %s (CVSS %.1f, EPSS %.1f%%). %s Affects %s (%s).",
			strings.ToUpper(adv.Severity), adv.CVSSScore, adv.EPSSScore*100, kevNote, adv.PackageName, adv.Ecosystem,
		)
	}
	if adv.Recommendation == "" {
		if adv.FixedVersion != "" {
			adv.Recommendation = fmt.Sprintf(
				"Upgrade %s (%s) to version %s or later, then restart any dependent running services and re-scan the endpoint to verify.",
				adv.PackageName, adv.Ecosystem, adv.FixedVersion,
			)
		} else {
			adv.Recommendation = fmt.Sprintf(
				"Check vendor security advisories for %s (%s) and apply the latest vendor security update or compensating WAF/network controls.",
				adv.PackageName, adv.Ecosystem,
			)
		}
	}
	if len(adv.AffectedConfigs) == 0 {
		cfg := map[string]any{
			"package":   adv.PackageName,
			"ecosystem": adv.Ecosystem,
		}
		if adv.Distro != "" {
			cfg["distro"] = adv.Distro
		}
		if adv.DistroRelease != "" {
			cfg["distro_release"] = adv.DistroRelease
		}
		if adv.AffectedRange != "" {
			cfg["vulnerable_range"] = adv.AffectedRange
		}
		if adv.FixedVersion != "" {
			cfg["fixed_version"] = adv.FixedVersion
		}
		if adv.PURLBase != "" {
			cfg["purl"] = adv.PURLBase
		}
		adv.AffectedConfigs = []map[string]any{cfg}
	}
	if len(adv.References) == 0 {
		var refs []string
		vid := strings.ToUpper(strings.TrimSpace(adv.VulnID))
		if strings.HasPrefix(vid, "CVE-") {
			refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+vid)
		}
		if vid != "" {
			refs = append(refs, "https://osv.dev/vulnerability/"+vid)
		}
		if adv.IsKEV {
			refs = append(refs, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
		}
		adv.References = refs
	}
}

// FetchLiveCVEDetails queries NVD 2.0 (for CVE-*) or OSV.dev (for GHSA-*/CVE-*) on demand
// when an operator clicks a vulnerability to inspect full description, CVSS vector, CWEs,
// and vulnerable CPE configurations. Returns true if any new fields were populated.
func FetchLiveCVEDetails(ctx context.Context, adv *models.Advisory) bool {
	if adv == nil {
		return false
	}
	if adv.Description != "" && adv.Description != adv.Summary && adv.CVSSVector != "" && len(adv.AffectedConfigs) > 0 {
		return false
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 5 * time.Second}
	updated := false

	vid := strings.ToUpper(strings.TrimSpace(adv.VulnID))
	if strings.HasPrefix(vid, "CVE-") {
		if nvdEnrich(reqCtx, client, vid, adv) {
			updated = true
		}
	}
	if adv.Description == "" || adv.Description == adv.Summary {
		if osvEnrichSingle(reqCtx, client, adv.VulnID, adv) {
			updated = true
		}
	}
	EnrichAdvisoryDefaults(adv)
	return updated
}

func nvdEnrich(ctx context.Context, client *http.Client, cveID string, adv *models.Advisory) bool {
	endpoint := "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + url.QueryEscape(cveID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "PatchGuard-Detail/1.0")
	if key := strings.TrimSpace(os.Getenv("NVD_API_KEY")); key != "" {
		req.Header.Set("apiKey", key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}

	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				Published    string `json:"published"`
				LastModified string `json:"lastModified"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					CvssMetricV31 []struct {
						CvssData struct {
							BaseScore             float64 `json:"baseScore"`
							BaseSeverity          string  `json:"baseSeverity"`
							VectorString          string  `json:"vectorString"`
							AttackVector          string  `json:"attackVector"`
							PrivilegesRequired    string  `json:"privilegesRequired"`
							UserInteraction       string  `json:"userInteraction"`
							ConfidentialityImpact string  `json:"confidentialityImpact"`
							IntegrityImpact       string  `json:"integrityImpact"`
							AvailabilityImpact    string  `json:"availabilityImpact"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
				} `json:"metrics"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
				Configurations []struct {
					Nodes []struct {
						CpeMatch []struct {
							Vulnerable            bool   `json:"vulnerable"`
							Criteria              string `json:"criteria"`
							VersionStartIncluding string `json:"versionStartIncluding"`
							VersionEndExcluding   string `json:"versionEndExcluding"`
							VersionEndIncluding   string `json:"versionEndIncluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || len(doc.Vulnerabilities) == 0 {
		return false
	}

	c := doc.Vulnerabilities[0].CVE
	changed := false
	for _, d := range c.Descriptions {
		if d.Lang == "en" && strings.TrimSpace(d.Value) != "" {
			adv.Description = strings.TrimSpace(d.Value)
			changed = true
			break
		}
	}
	if len(c.Metrics.CvssMetricV31) > 0 {
		m := c.Metrics.CvssMetricV31[0].CvssData
		if m.VectorString != "" {
			adv.CVSSVector = m.VectorString
			changed = true
		}
		if m.BaseScore > 0 && adv.CVSSScore == 0 {
			adv.CVSSScore = m.BaseScore
		}
		adv.Impact = fmt.Sprintf(
			"Attack Vector: %s | Privileges Required: %s | User Interaction: %s | Confidentiality: %s, Integrity: %s, Availability: %s.%s",
			m.AttackVector, m.PrivilegesRequired, m.UserInteraction,
			m.ConfidentialityImpact, m.IntegrityImpact, m.AvailabilityImpact,
			func() string {
				if adv.IsKEV {
					return " Actively exploited (CISA KEV)."
				}
				return ""
			}(),
		)
	}
	for _, w := range c.Weaknesses {
		for _, wd := range w.Description {
			if strings.HasPrefix(wd.Value, "CWE-") {
				adv.CWEIDs = append(adv.CWEIDs, wd.Value)
			}
		}
	}
	var cfgs []map[string]any
	for _, conf := range c.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.CpeMatch {
				if !m.Vulnerable {
					continue
				}
				entry := map[string]any{"cpe": m.Criteria}
				if m.VersionStartIncluding != "" {
					entry["version_start"] = m.VersionStartIncluding
				}
				if m.VersionEndExcluding != "" {
					entry["version_end_excl"] = m.VersionEndExcluding
				}
				if m.VersionEndIncluding != "" {
					entry["version_end_incl"] = m.VersionEndIncluding
				}
				cfgs = append(cfgs, entry)
				if len(cfgs) >= 12 {
					break
				}
			}
		}
	}
	if len(cfgs) > 0 {
		adv.AffectedConfigs = cfgs
	}
	if len(c.References) > 0 {
		var refs []string
		refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+cveID)
		for _, r := range c.References {
			if r.URL != "" && len(refs) < 10 {
				refs = append(refs, r.URL)
			}
		}
		adv.References = refs
	}
	if t, err := time.Parse("2006-01-02T15:04:05.000", c.Published); err == nil {
		adv.PublishedAt = t.UTC()
	}
	return changed
}

func osvEnrichSingle(ctx context.Context, client *http.Client, vulnID string, adv *models.Advisory) bool {
	det, err := fetchOSVVuln(ctx, client, vulnID)
	if err != nil {
		return false
	}
	changed := false
	if strings.TrimSpace(det.Details) != "" {
		adv.Description = strings.TrimSpace(det.Details)
		changed = true
	}
	if len(det.Aliases) > 0 {
		adv.Aliases = det.Aliases
	}
	for _, s := range det.Severity {
		if s.Score != "" && adv.CVSSVector == "" {
			adv.CVSSVector = s.Score
			changed = true
		}
	}
	if len(det.References) > 0 {
		var refs []string
		for _, r := range det.References {
			if r.URL != "" && len(refs) < 10 {
				refs = append(refs, r.URL)
			}
		}
		if len(refs) > 0 {
			adv.References = refs
		}
	}
	return changed
}
