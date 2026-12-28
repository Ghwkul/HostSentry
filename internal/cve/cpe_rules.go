package cve

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// CPERule defines a JSON-driven false-positive suppression rule.
type CPERule struct {
	ID             string `json:"id"`
	Action         string `json:"action"` // skip
	PackagePattern string `json:"package_pattern"`
	Ecosystem      string `json:"ecosystem,omitempty"`
	VulnID         string `json:"vuln_id,omitempty"`
	Reason         string `json:"reason"`
}

type cpeTranslationFile struct {
	Version string    `json:"version"`
	Rules   []CPERule `json:"rules"`
}

// LoadCPERules reads cpe_translations.json dynamically from disk so FP rules update without Go rebuilds.
func LoadCPERules() []CPERule {
	candidates := []string{
		os.Getenv("CPE_TRANSLATIONS_PATH"),
		"cpe_translations.json",
		"/app/cpe_translations.json",
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			continue
		}
		var f cpeTranslationFile
		if err := json.Unmarshal(b, &f); err == nil {
			return f.Rules
		}
	}
	return nil
}

// ShouldSuppressFinding returns true if a dynamic cpe_translations.json rule suppresses this match.
func ShouldSuppressFinding(rules []CPERule, pkgName, ecosystem, vulnID string) bool {
	pkg := strings.ToLower(strings.TrimSpace(pkgName))
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	vid := strings.ToUpper(strings.TrimSpace(vulnID))
	for _, r := range rules {
		if strings.ToLower(r.Action) != "skip" {
			continue
		}
		if r.Ecosystem != "" && strings.ToLower(r.Ecosystem) != eco {
			continue
		}
		if r.VulnID != "" && strings.ToUpper(r.VulnID) != vid {
			continue
		}
		if matchWildcard(strings.ToLower(r.PackagePattern), pkg) {
			return true
		}
	}
	return false
}

func matchWildcard(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	if strings.HasPrefix(pattern, "*") {
		return strings.HasSuffix(value, strings.TrimPrefix(pattern, "*"))
	}
	return pattern == value
}
