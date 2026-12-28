package reports

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
	"github.com/xuri/excelize/v2"
)

// Branding configures white-label CMS identity rendered in Excel reports.
type Branding struct {
	CompanyName  string `json:"company_name"`
	ProductName  string `json:"product_name"`
	ReportTitle  string `json:"report_title"`
	ReportFooter string `json:"report_footer"`
	LogoDataURL  string `json:"logo_data_url,omitempty"`
	PrimaryColor string `json:"primary_color"`
}

// ReportColumns defines the canonical 23 Nessus-style export columns shared by CSV and XLSX.
var ReportColumns = []string{
	"Plugin/Vuln ID",
	"CVE",
	"CVSS",
	"EPSS",
	"KEV",
	"Risk/Severity",
	"Host",
	"IP Address",
	"OS/Distro",
	"Port/Path",
	"Package",
	"Installed Version",
	"Fixed Version",
	"Synopsis",
	"Description",
	"Impact",
	"Solution/Recommendation",
	"See Also/References",
	"CWE",
	"First Seen",
	"Last Seen",
	"State",
	"Confidence/Source",
}

// EscapeCSVCell neutralizes spreadsheet formula injection by prefixing a single quote
// when a cell value (raw or left-trimmed of spaces) begins with =, +, -, @, \t, or \r.
func EscapeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	if isFormulaPrefix(s[0]) {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " ")
	if trimmed != "" && isFormulaPrefix(trimmed[0]) {
		return "'" + s
	}
	return s
}

func isFormulaPrefix(b byte) bool {
	return b == '=' || b == '+' || b == '-' || b == '@' || b == '\t' || b == '\r'
}

// BuildCSV serializes findings into an RFC 4180 CSV with 23 Nessus-style columns
// and mandatory formula-injection neutralization on every cell.
func BuildCSV(findings []models.Finding, assetsByID map[string]models.Asset, advsByID map[string]models.Advisory) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	if err := w.Write(ReportColumns); err != nil {
		return nil, fmt.Errorf("write csv header: %w", err)
	}

	sorted := sortFindings(findings)
	for _, f := range sorted {
		row := buildRowValues(f, assetsByID, advsByID)
		escaped := make([]string, len(row))
		for i, v := range row {
			escaped[i] = EscapeCSVCell(v)
		}
		if err := w.Write(escaped); err != nil {
			return nil, fmt.Errorf("write csv row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush csv: %w", err)
	}
	return buf.Bytes(), nil
}

// BuildXLSX generates a styled 3-sheet Nessus-style Excel workbook:
//  1. Executive Summary (branding, metadata, KPI breakdown, footer)
//  2. Host Summary (per-asset vulnerability posture)
//  3. Detailed Findings (all 23 canonical columns, frozen header, auto-filter, severity colors)
func BuildXLSX(
	branding Branding,
	findings []models.Finding,
	assetsByID map[string]models.Asset,
	advsByID map[string]models.Advisory,
	scopeLabel string,
) ([]byte, error) {
	branding = normalizeBranding(branding)
	primaryHex := sanitizeHexColor(branding.PrimaryColor, "1E3A8A")
	if strings.TrimSpace(scopeLabel) == "" {
		scopeLabel = "All Assets"
	}

	f := excelize.NewFile()
	defer f.Close()

	const (
		sheetExec    = "Executive Summary"
		sheetHosts   = "Host Summary"
		sheetDetails = "Detailed Findings"
	)

	// Rename default sheet and create the remaining two sheets.
	defaultSheet := f.GetSheetName(0)
	if err := f.SetSheetName(defaultSheet, sheetExec); err != nil {
		return nil, err
	}
	if _, err := f.NewSheet(sheetHosts); err != nil {
		return nil, err
	}
	if _, err := f.NewSheet(sheetDetails); err != nil {
		return nil, err
	}

	sorted := sortFindings(findings)

	// Reusable styles.
	bannerStyle, _ := f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Size: 16, Color: "FFFFFF"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{primaryHex}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center"},
	})
	subBannerStyle, _ := f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Italic: true, Size: 11, Color: "E2E8F0"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{primaryHex}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center"},
	})
	headerStyle, _ := f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Size: 10, Color: "FFFFFF"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{primaryHex}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center", WrapText: true},
		Border: []excelize.Border{
			{Type: "bottom", Color: "0F172A", Style: 1},
		},
	})
	labelStyle, _ := f.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Size: 10, Color: "334155"},
		Fill: excelize.Fill{Type: "pattern", Color: []string{"F1F5F9"}, Pattern: 1},
	})
	wrapStyle, _ := f.NewStyle(&excelize.Style{
		Alignment: &excelize.Alignment{Vertical: "top", WrapText: true},
	})
	footerStyle, _ := f.NewStyle(&excelize.Style{
		Font: &excelize.Font{Italic: true, Size: 9, Color: "64748B"},
	})
	sevStyles := buildSeverityStyles(f)

	// --- Sheet 1: Executive Summary ---
	_ = f.SetColWidth(sheetExec, "A", "A", 30)
	_ = f.SetColWidth(sheetExec, "B", "B", 24)
	_ = f.SetColWidth(sheetExec, "C", "D", 18)
	_ = f.MergeCell(sheetExec, "A1", "D1")
	_ = f.MergeCell(sheetExec, "A2", "D2")
	_ = f.SetRowHeight(sheetExec, 1, 32)
	_ = f.SetRowHeight(sheetExec, 2, 22)
	_ = f.SetCellStr(sheetExec, "A1", fmt.Sprintf("%s — %s", branding.CompanyName, branding.ReportTitle))
	_ = f.SetCellStr(sheetExec, "A2", fmt.Sprintf("Generated by %s", branding.ProductName))
	_ = f.SetCellStyle(sheetExec, "A1", "D1", bannerStyle)
	_ = f.SetCellStyle(sheetExec, "A2", "D2", subBannerStyle)

	nowStr := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	meta := [][2]string{
		{"Generated At (UTC)", nowStr},
		{"Report Scope", scopeLabel},
		{"Total Assets in Scope", fmt.Sprintf("%d", countUniqueAssets(sorted, assetsByID))},
		{"Total Findings Exported", fmt.Sprintf("%d", len(sorted))},
	}
	for i, m := range meta {
		r := 4 + i
		_ = f.SetCellStr(sheetExec, fmt.Sprintf("A%d", r), m[0])
		_ = f.SetCellStr(sheetExec, fmt.Sprintf("B%d", r), m[1])
		_ = f.SetCellStyle(sheetExec, fmt.Sprintf("A%d", r), fmt.Sprintf("A%d", r), labelStyle)
	}

	counts := summarizeCounts(sorted)
	_ = f.SetCellStr(sheetExec, "A9", "Metric")
	_ = f.SetCellStr(sheetExec, "B9", "Count")
	_ = f.SetCellStyle(sheetExec, "A9", "B9", headerStyle)

	kpis := []struct {
		label string
		val   int
		sev   string
	}{
		{"Critical Findings", counts.critical, "critical"},
		{"High Findings", counts.high, "high"},
		{"Medium Findings", counts.medium, "medium"},
		{"Low Findings", counts.low, "low"},
		{"CISA KEV (Actively Exploited)", counts.kev, "critical"},
		{"Open Findings", counts.open, ""},
		{"Accepted Risk / False Positive", counts.suppressed, ""},
		{"Verified / Patched", counts.resolved, ""},
	}
	for i, k := range kpis {
		r := 10 + i
		_ = f.SetCellStr(sheetExec, fmt.Sprintf("A%d", r), k.label)
		_ = f.SetCellInt(sheetExec, fmt.Sprintf("B%d", r), k.val)
		if k.sev != "" && k.val > 0 {
			if st, ok := sevStyles[k.sev]; ok {
				_ = f.SetCellStyle(sheetExec, fmt.Sprintf("B%d", r), fmt.Sprintf("B%d", r), st)
			}
		}
	}

	_ = f.MergeCell(sheetExec, "A20", "D20")
	_ = f.SetCellStr(sheetExec, "A20", branding.ReportFooter)
	_ = f.SetCellStyle(sheetExec, "A20", "D20", footerStyle)

	// --- Sheet 2: Host Summary ---
	hostCols := []string{"Host", "IP Address", "OS/Distro", "Online", "Critical", "High", "Medium", "Low", "KEV", "Total Open"}
	hostWidths := []float64{28, 22, 24, 10, 11, 10, 11, 10, 10, 12}
	for i, h := range hostCols {
		col, _ := excelize.ColumnNumberToName(i + 1)
		_ = f.SetCellStr(sheetHosts, col+"1", h)
		_ = f.SetColWidth(sheetHosts, col, col, hostWidths[i])
	}
	_ = f.SetCellStyle(sheetHosts, "A1", "J1", headerStyle)
	_ = f.SetRowHeight(sheetHosts, 1, 24)

	hostRows := buildHostSummaries(sorted, assetsByID)
	for idx, hr := range hostRows {
		r := idx + 2
		_ = f.SetCellStr(sheetHosts, fmt.Sprintf("A%d", r), hr.hostname)
		_ = f.SetCellStr(sheetHosts, fmt.Sprintf("B%d", r), hr.ip)
		_ = f.SetCellStr(sheetHosts, fmt.Sprintf("C%d", r), hr.os)
		_ = f.SetCellStr(sheetHosts, fmt.Sprintf("D%d", r), hr.online)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("E%d", r), hr.critical)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("F%d", r), hr.high)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("G%d", r), hr.medium)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("H%d", r), hr.low)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("I%d", r), hr.kev)
		_ = f.SetCellInt(sheetHosts, fmt.Sprintf("J%d", r), hr.open)
		if hr.critical > 0 {
			_ = f.SetCellStyle(sheetHosts, fmt.Sprintf("E%d", r), fmt.Sprintf("E%d", r), sevStyles["critical"])
		}
		if hr.kev > 0 {
			_ = f.SetCellStyle(sheetHosts, fmt.Sprintf("I%d", r), fmt.Sprintf("I%d", r), sevStyles["critical"])
		}
	}
	hostLastRow := len(hostRows) + 1
	if hostLastRow < 1 {
		hostLastRow = 1
	}
	_ = f.AutoFilter(sheetHosts, fmt.Sprintf("A1:J%d", hostLastRow), nil)
	_ = f.SetPanes(sheetHosts, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})

	// --- Sheet 3: Detailed Findings (23 Nessus-style columns) ---
	detailWidths := []float64{
		18, 18, 8, 9, 8, 13, 24, 18, 20, 26,
		22, 22, 22, 34, 48, 34, 40, 36, 16, 19, 19, 14, 22,
	}
	lastCol, _ := excelize.ColumnNumberToName(len(ReportColumns))
	for i, colName := range ReportColumns {
		col, _ := excelize.ColumnNumberToName(i + 1)
		_ = f.SetCellStr(sheetDetails, col+"1", colName)
		if i < len(detailWidths) {
			_ = f.SetColWidth(sheetDetails, col, col, detailWidths[i])
		}
	}
	_ = f.SetCellStyle(sheetDetails, "A1", lastCol+"1", headerStyle)
	_ = f.SetRowHeight(sheetDetails, 1, 26)

	for idx, finding := range sorted {
		r := idx + 2
		vals := buildRowValues(finding, assetsByID, advsByID)
		for ci, v := range vals {
			cell, _ := excelize.CoordinatesToCellName(ci+1, r)
			// Always write strictly as string to eliminate formula evaluation in Excel.
			_ = f.SetCellStr(sheetDetails, cell, v)
		}
		_ = f.SetCellStyle(sheetDetails, fmt.Sprintf("N%d", r), fmt.Sprintf("R%d", r), wrapStyle)
		sev := strings.ToLower(strings.TrimSpace(finding.Severity))
		if st, ok := sevStyles[sev]; ok {
			_ = f.SetCellStyle(sheetDetails, fmt.Sprintf("F%d", r), fmt.Sprintf("F%d", r), st)
		}
		if finding.IsKEV {
			_ = f.SetCellStyle(sheetDetails, fmt.Sprintf("E%d", r), fmt.Sprintf("E%d", r), sevStyles["critical"])
		}
	}

	detailLastRow := len(sorted) + 1
	if detailLastRow < 1 {
		detailLastRow = 1
	}
	_ = f.AutoFilter(sheetDetails, fmt.Sprintf("A1:%s%d", lastCol, detailLastRow), nil)
	_ = f.SetPanes(sheetDetails, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})

	buf, err := f.WriteToBuffer()
	if err != nil {
		return nil, fmt.Errorf("write xlsx buffer: %w", err)
	}
	return buf.Bytes(), nil
}

func buildRowValues(f models.Finding, assetsByID map[string]models.Asset, advsByID map[string]models.Advisory) []string {
	asset := assetsByID[f.AssetID]
	adv := advsByID[f.AdvisoryID]

	vulnID := strings.TrimSpace(f.VulnID)
	cveID := ""
	if strings.HasPrefix(strings.ToUpper(vulnID), "CVE-") {
		cveID = strings.ToUpper(vulnID)
	} else {
		for _, al := range adv.Aliases {
			if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
				cveID = strings.ToUpper(al)
				break
			}
		}
	}

	host := f.Hostname
	if host == "" {
		host = asset.Hostname
	}
	ipStr := strings.Join(asset.IPAddrs, ", ")

	osDistro := formatOS(f.Distro, f.DistroRelease, asset)
	portPath := ""
	if adv.PURLBase != "" {
		portPath = adv.PURLBase
	}

	kevStr := "No"
	if f.IsKEV {
		kevStr = "Yes"
	}

	synopsis := strings.TrimSpace(f.Summary)
	if synopsis == "" {
		synopsis = strings.TrimSpace(adv.Summary)
	}
	desc := strings.TrimSpace(adv.Description)
	if desc == "" {
		desc = synopsis
	}
	impact := strings.TrimSpace(adv.Impact)
	solution := strings.TrimSpace(adv.Recommendation)
	if solution == "" && f.FixedVersion != "" {
		solution = fmt.Sprintf("Upgrade %s to %s or later and verify running processes.", f.PackageName, f.FixedVersion)
	}
	refs := strings.Join(adv.References, "; ")
	cwes := strings.Join(adv.CWEIDs, ", ")

	firstSeen := formatTimestamp(f.FirstSeenAt)
	lastSeen := formatTimestamp(f.LastSeenAt)

	confSource := f.Confidence
	if adv.Source != "" {
		if confSource != "" {
			confSource = confSource + " / " + adv.Source
		} else {
			confSource = adv.Source
		}
	} else if f.MatchBasis != "" {
		confSource = confSource + " / " + f.MatchBasis
	}

	return []string{
		vulnID,
		cveID,
		fmt.Sprintf("%.1f", f.CVSSScore),
		fmt.Sprintf("%.1f%%", f.EPSSScore*100),
		kevStr,
		strings.ToUpper(strings.TrimSpace(f.Severity)),
		host,
		ipStr,
		osDistro,
		portPath,
		f.PackageName,
		f.InstalledVersion,
		f.FixedVersion,
		synopsis,
		desc,
		impact,
		solution,
		refs,
		cwes,
		firstSeen,
		lastSeen,
		f.State,
		confSource,
	}
}

func formatOS(distro, rel string, asset models.Asset) string {
	d := strings.TrimSpace(distro)
	r := strings.TrimSpace(rel)
	if d == "" {
		d = strings.TrimSpace(asset.Distro)
	}
	if r == "" {
		r = strings.TrimSpace(asset.DistroRelease)
	}
	if d != "" && r != "" {
		return d + " " + r
	}
	if d != "" {
		return d
	}
	return strings.TrimSpace(asset.OSFamily)
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func normalizeBranding(b Branding) Branding {
	if strings.TrimSpace(b.CompanyName) == "" {
		b.CompanyName = "HostSentry Security"
	}
	if strings.TrimSpace(b.ProductName) == "" {
		b.ProductName = "HostSentry Enterprise"
	}
	if strings.TrimSpace(b.ReportTitle) == "" {
		b.ReportTitle = "Vulnerability Assessment Report"
	}
	if strings.TrimSpace(b.ReportFooter) == "" {
		b.ReportFooter = "Confidential — Generated by HostSentry Enterprise VA & Patch Management Platform"
	}
	return b
}

func sanitizeHexColor(raw, fallback string) string {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "#")
	if len(s) != 6 {
		return fallback
	}
	for i := 0; i < 6; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return fallback
		}
	}
	return strings.ToUpper(s)
}

func buildSeverityStyles(f *excelize.File) map[string]int {
	defs := map[string]struct{ bg, fg string }{
		"critical": {"FECACA", "991B1B"},
		"high":     {"FED7AA", "9A3412"},
		"medium":   {"FEF08A", "854D0E"},
		"low":      {"DBEAFE", "1E40AF"},
		"info":     {"E5E7EB", "374151"},
	}
	out := make(map[string]int, len(defs))
	for k, v := range defs {
		st, err := f.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: v.fg},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{v.bg}, Pattern: 1},
			Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		})
		if err == nil {
			out[k] = st
		}
	}
	return out
}

type summaryCounts struct {
	critical   int
	high       int
	medium     int
	low        int
	kev        int
	open       int
	suppressed int
	resolved   int
}

func summarizeCounts(findings []models.Finding) summaryCounts {
	var c summaryCounts
	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			c.critical++
		case "high":
			c.high++
		case "medium":
			c.medium++
		case "low":
			c.low++
		}
		if f.IsKEV {
			c.kev++
		}
		switch strings.ToLower(f.State) {
		case "open", "in_progress", "reopened", "":
			c.open++
		case "accepted_risk", "false_positive", "not_applicable":
			c.suppressed++
		case "verified", "patched", "advisory_retracted":
			c.resolved++
		}
	}
	return c
}

type hostSummary struct {
	hostname string
	ip       string
	os       string
	online   string
	critical int
	high     int
	medium   int
	low      int
	kev      int
	open     int
}

func buildHostSummaries(findings []models.Finding, assetsByID map[string]models.Asset) []hostSummary {
	m := make(map[string]*hostSummary)
	for id, a := range assetsByID {
		on := "No"
		if a.Online {
			on = "Yes"
		}
		m[id] = &hostSummary{
			hostname: a.Hostname,
			ip:       strings.Join(a.IPAddrs, ", "),
			os:       formatOS(a.Distro, a.DistroRelease, a),
			online:   on,
		}
	}
	for _, f := range findings {
		hs, ok := m[f.AssetID]
		if !ok {
			hs = &hostSummary{
				hostname: f.Hostname,
				os:       formatOS(f.Distro, f.DistroRelease, models.Asset{}),
				online:   "Unknown",
			}
			m[f.AssetID] = hs
		}
		switch strings.ToLower(f.Severity) {
		case "critical":
			hs.critical++
		case "high":
			hs.high++
		case "medium":
			hs.medium++
		case "low":
			hs.low++
		}
		if f.IsKEV {
			hs.kev++
		}
		st := strings.ToLower(f.State)
		if st == "open" || st == "in_progress" || st == "reopened" || st == "" {
			hs.open++
		}
	}

	out := make([]hostSummary, 0, len(m))
	for _, hs := range m {
		out = append(out, *hs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].critical != out[j].critical {
			return out[i].critical > out[j].critical
		}
		if out[i].kev != out[j].kev {
			return out[i].kev > out[j].kev
		}
		if out[i].open != out[j].open {
			return out[i].open > out[j].open
		}
		return out[i].hostname < out[j].hostname
	})
	return out
}

func countUniqueAssets(findings []models.Finding, assetsByID map[string]models.Asset) int {
	if len(assetsByID) > 0 {
		return len(assetsByID)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		if f.AssetID != "" {
			seen[f.AssetID] = true
		}
	}
	return len(seen)
}

func sortFindings(in []models.Finding) []models.Finding {
	out := make([]models.Finding, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsKEV != out[j].IsKEV {
			return out[i].IsKEV
		}
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].VulnID < out[j].VulnID
	})
	return out
}
