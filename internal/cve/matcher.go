package cve

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

// MatchAssetAgainstAdvisories evaluates a single asset's inventory items against all
// active advisories using a reverse index and distro-backport precedence rules.
func MatchAssetAgainstAdvisories(asset models.Asset, items []models.InventoryItem, advisories []models.Advisory) []models.Finding {
	if len(items) == 0 || len(advisories) == 0 {
		return nil
	}

	// Build reverse index: matchKey -> []Advisory.
	idx := make(map[string][]models.Advisory, len(advisories)*2)
	for _, adv := range advisories {
		if strings.EqualFold(adv.Status, "rejected") || strings.EqualFold(adv.Status, "disputed") {
			continue
		}
		for _, k := range advisoryMatchKeys(adv) {
			idx[k] = append(idx[k], adv)
		}
	}

	now := time.Now().UTC()
	cpeRules := LoadCPERules()
	bestByKey := make(map[string]models.Finding)
	seenAdvItem := make(map[string]bool)

	for _, item := range items {
		keys := itemMatchKeys(asset, item)
		if len(keys) == 0 {
			continue
		}

		// Collect unique candidate advisories for this item.
		var candidates []models.Advisory
		for _, k := range keys {
			for _, adv := range idx[k] {
				dedup := adv.ID + "|" + item.ItemKey
				if !seenAdvItem[dedup] {
					seenAdvItem[dedup] = true
					candidates = append(candidates, adv)
				}
			}
		}

		if len(candidates) == 0 {
			continue
		}

		isDistroManaged := isDistroManagedItem(asset, item)

		// Track VulnIDs that have an authoritative distro advisory for this item.
		distroCoveredVuln := make(map[string]bool)
		for _, adv := range candidates {
			if adv.Distro != "" && distroMatches(adv.Distro, asset.Distro) {
				distroCoveredVuln[strings.ToUpper(adv.VulnID)] = true
			}
		}

		for _, adv := range candidates {
			if ShouldSuppressFinding(cpeRules, item.Name, item.Ecosystem, adv.VulnID) {
				continue
			}
			finding, ok := evaluateItemAgainstAdvisory(asset, item, adv, isDistroManaged, distroCoveredVuln, now)
			if !ok {
				continue
			}

			dedupKey := strings.ToUpper(finding.VulnID) + "|" + strings.ToLower(finding.PackageName)
			if prev, exists := bestByKey[dedupKey]; !exists || preferFinding(finding, prev) {
				bestByKey[dedupKey] = finding
			}
		}
	}

	out := make([]models.Finding, 0, len(bestByKey))
	for _, f := range bestByKey {
		out = append(out, f)
	}
	return out
}

// MatchAdvisoryAgainstFleet evaluates a newly published/updated or simulated advisory
// against all managed assets in seconds using an inverted package-key index.
func MatchAdvisoryAgainstFleet(adv models.Advisory, assets []models.Asset, itemsByAsset map[string][]models.InventoryItem) []models.Finding {
	if strings.EqualFold(adv.Status, "rejected") || strings.EqualFold(adv.Status, "disputed") {
		return nil
	}

	advKeys := make(map[string]bool)
	for _, k := range advisoryMatchKeys(adv) {
		advKeys[k] = true
	}

	now := time.Now().UTC()
	var findings []models.Finding

	for _, asset := range assets {
		items := itemsByAsset[asset.ID]
		if len(items) == 0 {
			continue
		}
		// Fast distro filter when the advisory is scoped to a specific OS/distro.
		if adv.Distro != "" && !distroMatches(adv.Distro, asset.Distro) {
			continue
		}

		bestByPkg := make(map[string]models.Finding)
		for _, item := range items {
			matchedKey := false
			for _, ik := range itemMatchKeys(asset, item) {
				if advKeys[ik] {
					matchedKey = true
					break
				}
			}
			if !matchedKey {
				continue
			}

			isDistroManaged := isDistroManagedItem(asset, item)
			finding, ok := evaluateItemAgainstAdvisory(asset, item, adv, isDistroManaged, nil, now)
			if !ok {
				continue
			}

			pkgKey := strings.ToLower(finding.PackageName)
			if prev, exists := bestByPkg[pkgKey]; !exists || preferFinding(finding, prev) {
				bestByPkg[pkgKey] = finding
			}
		}

		for _, f := range bestByPkg {
			findings = append(findings, f)
		}
	}

	return findings
}

// BuildBlastRadiusNotification collapses N impacted-host findings from a single
// advisory into one actionable blast-radius alert to prevent alert flooding.
func BuildBlastRadiusNotification(adv models.Advisory, findings []models.Finding) models.Notification {
	now := time.Now().UTC()
	count := len(findings)

	critCount := 0
	highCount := 0
	maxRisk := 0
	hostSet := make(map[string]bool, count)
	hosts := make([]string, 0, count)

	for _, f := range findings {
		if f.RiskScore > maxRisk {
			maxRisk = f.RiskScore
		}
		switch strings.ToLower(f.Severity) {
		case "critical":
			critCount++
		case "high":
			highCount++
		}
		h := strings.TrimSpace(f.Hostname)
		if h != "" && !hostSet[h] {
			hostSet[h] = true
			hosts = append(hosts, h)
		}
	}

	severity := strings.ToLower(strings.TrimSpace(adv.Severity))
	if maxRisk > 0 {
		severity = ScoreToSeverity(maxRisk)
	}
	if adv.IsKEV {
		severity = "critical"
	}
	if severity == "" {
		severity = "medium"
	}

	title := fmt.Sprintf("%s affects %d server", adv.VulnID, count)
	if count != 1 {
		title += "s"
	}
	if adv.IsKEV {
		title += " [CISA KEV]"
	}

	sample := formatHostSample(hosts, 3)
	msg := fmt.Sprintf("Package '%s' — %d impacted host(s)", adv.PackageName, count)
	if critCount > 0 || highCount > 0 {
		msg += fmt.Sprintf(" (%d critical, %d high)", critCount, highCount)
	}
	if sample != "" {
		msg += fmt.Sprintf(". Hosts: %s.", sample)
	} else {
		msg += "."
	}
	if adv.FixedVersion != "" {
		msg += fmt.Sprintf(" Fix: upgrade to %s.", adv.FixedVersion)
	}

	return models.Notification{
		ID:            deterministicUUID("notif", adv.VulnID, adv.PackageName, now.Format(time.RFC3339Nano)),
		Type:          "cve_blast_radius",
		Severity:      severity,
		Title:         title,
		Message:       msg,
		VulnID:        adv.VulnID,
		AffectedCount: count,
		Acked:         false,
		CreatedAt:     now,
	}
}

func evaluateItemAgainstAdvisory(
	asset models.Asset,
	item models.InventoryItem,
	adv models.Advisory,
	isDistroManaged bool,
	distroCoveredVuln map[string]bool,
	now time.Time,
) (models.Finding, bool) {
	advDistro := normalizeDistro(adv.Distro)
	assetDistro := normalizeDistro(asset.Distro)

	// 1. Check distro / release compatibility for distro-scoped advisories.
	if advDistro != "" {
		if !distroMatches(advDistro, assetDistro) {
			return models.Finding{}, false
		}
		if adv.DistroRelease != "" && asset.DistroRelease != "" && !releaseMatches(adv.DistroRelease, asset.DistroRelease) {
			return models.Finding{}, false
		}
	}

	// 2. Enforce distro backport precedence:
	//    If this item is managed by a Linux distro package manager (full EVR present),
	//    never fall back to naive upstream NVD advisories (prevents backport false positives).
	if advDistro == "" && isDistroManaged {
		if distroCoveredVuln != nil && distroCoveredVuln[strings.ToUpper(adv.VulnID)] {
			return models.Finding{}, false
		}
		src := strings.ToLower(strings.TrimSpace(adv.Source))
		if src == "nvd" || src == "upstream" || src == "upstream-cpe" {
			return models.Finding{}, false
		}
	}

	// 3. Determine installed version and comparison scheme.
	installed := strings.TrimSpace(item.EVR)
	if installed == "" {
		installed = strings.TrimSpace(item.Version)
	}
	scheme := adv.VersionScheme
	if scheme == "" {
		scheme = inferScheme(asset, item)
	}

	// 4. Evaluate version range or implicit "< FixedVersion".
	if !IsVersionAffected(scheme, installed, adv.AffectedRange, adv.FixedVersion) {
		return models.Finding{}, false
	}

	confidence := strings.ToLower(strings.TrimSpace(item.Confidence))
	if confidence == "" {
		confidence = "exact"
	}

	matchBasis := "upstream_purl"
	switch {
	case advDistro != "" && isDistroManaged:
		matchBasis = "distro_backport_evr"
	case advDistro != "":
		matchBasis = "vendor_advisory"
	case strings.EqualFold(adv.Source, "simulated"):
		matchBasis = "simulated_cve_drop"
	case strings.HasPrefix(strings.ToLower(adv.PURLBase), "pkg:"):
		matchBasis = "purl_exact"
	}

	risk := ComputeRiskScore(adv, asset, confidence)
	sev := ScoreToSeverity(risk)

	pkgName := item.Name
	if pkgName == "" {
		pkgName = adv.PackageName
	}

	f := models.Finding{
		ID:               deterministicUUID("finding", asset.ID, strings.ToUpper(adv.VulnID), strings.ToLower(pkgName)),
		AssetID:          asset.ID,
		Hostname:         asset.Hostname,
		Distro:           asset.Distro,
		DistroRelease:    asset.DistroRelease,
		VulnID:           adv.VulnID,
		AdvisoryID:       adv.ID,
		PackageName:      pkgName,
		InstalledVersion: installed,
		FixedVersion:     adv.FixedVersion,
		MatchBasis:       matchBasis,
		Confidence:       confidence,
		RiskScore:        risk,
		Severity:         sev,
		IsKEV:            adv.IsKEV,
		CVSSScore:        adv.CVSSScore,
		EPSSScore:        adv.EPSSScore,
		State:            "open",
		Summary:          adv.Summary,
		FirstSeenAt:      now,
		LastSeenAt:       now,
	}
	return f, true
}

func preferFinding(candidate, existing models.Finding) bool {
	if candidate.MatchBasis == "distro_backport_evr" && existing.MatchBasis != "distro_backport_evr" {
		return true
	}
	if candidate.MatchBasis != "distro_backport_evr" && existing.MatchBasis == "distro_backport_evr" {
		return false
	}
	return candidate.RiskScore > existing.RiskScore
}

// --- Reverse-index key builders ---

func advisoryMatchKeys(adv models.Advisory) []string {
	var keys []string
	distro := normalizeDistro(adv.Distro)
	rel := strings.ToLower(strings.TrimSpace(adv.DistroRelease))
	pkg := strings.ToLower(strings.TrimSpace(adv.PackageName))
	src := strings.ToLower(strings.TrimSpace(adv.SourcePkg))
	eco := strings.ToLower(strings.TrimSpace(adv.Ecosystem))

	addPkgKeys := func(name string) {
		if name == "" {
			return
		}
		if distro != "" {
			if rel != "" {
				keys = append(keys, "distro:"+distro+":"+rel+":"+name)
			}
			keys = append(keys, "distro:"+distro+"::"+name)
		}
		if eco != "" && eco != "generic" {
			keys = append(keys, "pkg:"+eco+":"+name)
		}
		if distro == "" {
			keys = append(keys, "name:"+name)
		}
	}

	addPkgKeys(pkg)
	if src != "" && src != pkg {
		addPkgKeys(src)
	}

	if adv.PURLBase != "" {
		keys = append(keys, normalizePURLKeys(adv.PURLBase)...)
	}
	return dedupStrings(keys)
}

func itemMatchKeys(asset models.Asset, item models.InventoryItem) []string {
	var keys []string
	distro := normalizeDistro(asset.Distro)
	rel := strings.ToLower(strings.TrimSpace(asset.DistroRelease))
	name := strings.ToLower(strings.TrimSpace(item.Name))
	src := strings.ToLower(strings.TrimSpace(item.SourcePkg))
	eco := strings.ToLower(strings.TrimSpace(item.Ecosystem))

	addNameKeys := func(n string) {
		if n == "" {
			return
		}
		if distro != "" {
			if rel != "" {
				keys = append(keys, "distro:"+distro+":"+rel+":"+n)
				// Also index major release for RHEL-family (e.g., "9.4" -> "9").
				if dot := strings.IndexByte(rel, '.'); dot > 0 {
					keys = append(keys, "distro:"+distro+":"+rel[:dot]+":"+n)
				}
			}
			keys = append(keys, "distro:"+distro+"::"+n)
		}
		if eco != "" {
			keys = append(keys, "pkg:"+eco+":"+n)
		}
		keys = append(keys, "name:"+n)
	}

	addNameKeys(name)
	if src != "" && src != name {
		addNameKeys(src)
	}

	if item.PURLBase != "" {
		keys = append(keys, normalizePURLKeys(item.PURLBase)...)
	}
	return dedupStrings(keys)
}

func normalizePURLKeys(purl string) []string {
	p := strings.ToLower(strings.TrimSpace(purl))
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if at := strings.LastIndexByte(p, '@'); at > 0 && at > strings.LastIndexByte(p, '/') {
		// Keep scoped npm packages (@angular/core) intact; only strip trailing @version.
		p = p[:at]
	}
	keys := []string{"purl:" + p}
	if decoded, err := url.PathUnescape(p); err == nil && decoded != p {
		keys = append(keys, "purl:"+decoded)
	}
	return keys
}

func isDistroManagedItem(asset models.Asset, item models.InventoryItem) bool {
	if item.EVR == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(item.Ecosystem)) {
	case "deb", "dpkg", "ubuntu", "debian", "rpm", "rhel", "alma", "almalinux", "rocky", "centos", "suse", "apk", "alpine":
		return true
	}
	switch normalizeDistro(asset.Distro) {
	case "ubuntu", "debian", "rhel", "alma", "rocky", "centos", "alpine", "suse", "amzn":
		return strings.EqualFold(item.ItemType, "os_pkg") ||
			strings.EqualFold(item.ItemType, "package") ||
			strings.EqualFold(item.CollectorScope, "os_pkg")
	}
	return false
}

func normalizeDistro(d string) string {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "ubuntu":
		return "ubuntu"
	case "debian":
		return "debian"
	case "rhel", "redhat", "red hat", "red hat enterprise linux":
		return "rhel"
	case "alma", "almalinux":
		return "rhel"
	case "rocky", "rocky linux":
		return "rhel"
	case "centos":
		return "rhel"
	case "alpine", "alpine linux":
		return "alpine"
	case "suse", "sles", "opensuse":
		return "suse"
	case "amzn", "amazon", "amazon linux":
		return "amzn"
	case "windows", "windows server", "microsoft windows":
		return "windows"
	case "macos", "darwin", "mac os x":
		return "macos"
	case "freebsd":
		return "freebsd"
	default:
		return strings.ToLower(strings.TrimSpace(d))
	}
}

func distroMatches(advDistro, assetDistro string) bool {
	return normalizeDistro(advDistro) == normalizeDistro(assetDistro)
}

func releaseMatches(advRel, assetRel string) bool {
	a := strings.ToLower(strings.TrimSpace(advRel))
	b := strings.ToLower(strings.TrimSpace(assetRel))
	if a == b {
		return true
	}
	// Allow RHEL-style major release match ("9" matches "9.4") and Alpine ("3.20" matches "3.20.3").
	if strings.HasPrefix(b, a+".") {
		return true
	}
	return false
}

func inferScheme(asset models.Asset, item models.InventoryItem) string {
	if item.Ecosystem != "" {
		return normalizeScheme(item.Ecosystem)
	}
	return normalizeScheme(asset.Distro)
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func formatHostSample(hosts []string, limit int) string {
	if len(hosts) == 0 {
		return ""
	}
	if len(hosts) <= limit {
		return strings.Join(hosts, ", ")
	}
	return fmt.Sprintf("%s, +%d more", strings.Join(hosts[:limit], ", "), len(hosts)-limit)
}
