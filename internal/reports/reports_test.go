package reports

import (
	"bytes"
	"encoding/csv"
	"testing"
	"time"

	"github.com/patchguard/patchguard/internal/models"
	"github.com/xuri/excelize/v2"
)

func TestEscapeCSVCell(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"normal", "openssl 3.0.2", "openssl 3.0.2"},
		{"equals formula", "=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0"},
		{"plus formula", "+1+1", "'+1+1"},
		{"minus formula", "-2+3", "'-2+3"},
		{"at formula", "@SUM(A1:A2)", "'@SUM(A1:A2)"},
		{"tab prefix", "\t=1+1", "'\t=1+1"},
		{"cr prefix", "\r=1+1", "'\r=1+1"},
		{"leading spaces formula", "  =HYPERLINK(\"http://evil\")", "'  =HYPERLINK(\"http://evil\")"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EscapeCSVCell(tc.in)
			if got != tc.want {
				t.Fatalf("EscapeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func sampleReportData() ([]models.Finding, map[string]models.Asset, map[string]models.Advisory) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	assets := map[string]models.Asset{
		"a1": {
			ID: "a1", Hostname: "web-01", IPAddrs: []string{"192.0.2.10"},
			Distro: "ubuntu", DistroRelease: "22.04", Online: true,
		},
	}
	advs := map[string]models.Advisory{
		"adv1": {
			ID: "adv1", VulnID: "CVE-2024-6387", Source: "ubuntu-usn",
			PURLBase: "pkg:deb/ubuntu/openssh-server",
			Description: "=MALICIOUS_FORMULA()",
			Impact: "Remote root execution.",
			Recommendation: "Upgrade openssh-server to 1:8.9p1-3ubuntu0.10.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-6387"},
			CWEIDs: []string{"CWE-362"},
		},
	}
	findings := []models.Finding{
		{
			ID: "f1", AssetID: "a1", Hostname: "web-01",
			Distro: "ubuntu", DistroRelease: "22.04",
			VulnID: "CVE-2024-6387", AdvisoryID: "adv1",
			PackageName: "openssh-server", InstalledVersion: "1:8.9p1-3ubuntu0.9",
			FixedVersion: "1:8.9p1-3ubuntu0.10", MatchBasis: "distro_backport_evr",
			Confidence: "exact", RiskScore: 95, Severity: "critical",
			IsKEV: true, CVSSScore: 8.1, EPSSScore: 0.72, State: "open",
			Summary: "regreSSHion signal-handler race condition",
			FirstSeenAt: now, LastSeenAt: now,
		},
	}
	return findings, assets, advs
}

func TestBuildCSV(t *testing.T) {
	findings, assets, advs := sampleReportData()
	data, err := BuildCSV(findings, assets, advs)
	if err != nil {
		t.Fatalf("BuildCSV failed: %v", err)
	}

	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV failed: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected header + 1 data row, got %d", len(rows))
	}
	if len(rows[0]) != 23 {
		t.Fatalf("expected 23 Nessus columns, got %d", len(rows[0]))
	}
	if rows[0][0] != "Plugin/Vuln ID" || rows[0][22] != "Confidence/Source" {
		t.Fatalf("unexpected CSV headers: %v", rows[0])
	}
	// Description column (index 14) must be formula-neutralized.
	if rows[1][14] != "'=MALICIOUS_FORMULA()" {
		t.Fatalf("expected neutralized formula cell, got %q", rows[1][14])
	}
	if rows[1][4] != "Yes" || rows[1][5] != "CRITICAL" {
		t.Fatalf("unexpected KEV/severity values: kev=%q sev=%q", rows[1][4], rows[1][5])
	}
}

func TestBuildXLSX(t *testing.T) {
	findings, assets, advs := sampleReportData()
	branding := Branding{
		CompanyName:  "Acme Corp",
		ProductName:  "Acme Guard",
		ReportTitle:  "Monthly CVE Report",
		ReportFooter: "Internal Confidential",
		PrimaryColor: "#0F172A",
	}

	data, err := BuildXLSX(branding, findings, assets, advs, "Production Fleet")
	if err != nil {
		t.Fatalf("BuildXLSX failed: %v", err)
	}
	if len(data) < 4 || data[0] != 'P' || data[1] != 'K' {
		t.Fatalf("expected valid ZIP/XLSX magic header PK")
	}

	wb, err := excelize.OpenReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("excelize.OpenReader failed: %v", err)
	}
	defer wb.Close()

	sheets := wb.GetSheetList()
	wantSheets := []string{"Executive Summary", "Host Summary", "Detailed Findings"}
	if len(sheets) != len(wantSheets) {
		t.Fatalf("expected 3 sheets, got %v", sheets)
	}
	for i, name := range wantSheets {
		if sheets[i] != name {
			t.Fatalf("sheet[%d] = %q, want %q", i, sheets[i], name)
		}
	}

	title, _ := wb.GetCellValue("Executive Summary", "A1")
	if title != "Acme Corp — Monthly CVE Report" {
		t.Fatalf("unexpected banner title: %q", title)
	}
	detailRows, err := wb.GetRows("Detailed Findings")
	if err != nil {
		t.Fatalf("GetRows failed: %v", err)
	}
	if len(detailRows) != 2 || len(detailRows[0]) != 23 {
		t.Fatalf("expected 2 rows x 23 cols in Detailed Findings, got %d rows x %d cols", len(detailRows), len(detailRows[0]))
	}
	hostRows, err := wb.GetRows("Host Summary")
	if err != nil {
		t.Fatalf("GetRows Host Summary failed: %v", err)
	}
	if len(hostRows) != 2 || hostRows[1][0] != "web-01" {
		t.Fatalf("unexpected Host Summary rows: %v", hostRows)
	}
}
