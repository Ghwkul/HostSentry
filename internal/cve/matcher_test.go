package cve

import (
	"testing"

	"github.com/patchguard/patchguard/internal/models"
)

func TestDistroBackportPrecedenceSuppressesUpstreamFP(t *testing.T) {
	asset := models.Asset{
		ID:              "asset-1",
		Hostname:        "web-ubuntu-01",
		OSFamily:        "linux",
		Distro:          "ubuntu",
		DistroRelease:   "22.04",
		Env:             "prod",
		Criticality:     5,
		InternetExposed: true,
	}
	items := []models.InventoryItem{
		{
			AssetID:        "asset-1",
			CollectorScope: "os_pkg",
			ItemKey:        "os_pkg:deb:nginx:amd64",
			ItemType:       "os_pkg",
			Ecosystem:      "deb",
			Name:           "nginx",
			SourcePkg:      "nginx",
			PURLBase:       "pkg:deb/ubuntu/nginx",
			Version:        "1.18.0-6ubuntu14.5",
			EVR:            "1.18.0-6ubuntu14.5",
			Confidence:     "exact",
		},
	}

	advisories := SeedBuiltInAdvisories()
	findings := MatchAssetAgainstAdvisories(asset, items, advisories)

	// Patched Ubuntu backport (1.18.0-6ubuntu14.5) must NOT trigger either
	// CVE-2023-44487 (fixed in 1.18.0-6ubuntu14.4) OR upstream NVD CVE-2021-23017 (<1.20.1).
	if len(findings) != 0 {
		t.Fatalf("expected 0 false-positive findings for patched Ubuntu nginx, got %+v", findings)
	}
}

func TestMatchAssetAndBlastRadiusGrouping(t *testing.T) {
	assets := []models.Asset{
		{
			ID: "a1", Hostname: "edge-01", OSFamily: "linux", Distro: "ubuntu",
			DistroRelease: "22.04", Env: "prod", Criticality: 5, InternetExposed: true,
		},
		{
			ID: "a2", Hostname: "app-02", OSFamily: "linux", Distro: "ubuntu",
			DistroRelease: "22.04", Env: "uat", Criticality: 3, InternetExposed: false,
		},
	}
	itemsByAsset := map[string][]models.InventoryItem{
		"a1": {
			{
				AssetID: "a1", CollectorScope: "os_pkg", ItemKey: "os_pkg:deb:nginx",
				ItemType: "os_pkg", Ecosystem: "deb", Name: "nginx", SourcePkg: "nginx",
				PURLBase: "pkg:deb/ubuntu/nginx", Version: "1.18.0-6ubuntu14.3",
				EVR: "1.18.0-6ubuntu14.3", Confidence: "exact",
			},
		},
		"a2": {
			{
				AssetID: "a2", CollectorScope: "os_pkg", ItemKey: "os_pkg:deb:nginx",
				ItemType: "os_pkg", Ecosystem: "deb", Name: "nginx", SourcePkg: "nginx",
				PURLBase: "pkg:deb/ubuntu/nginx", Version: "1.18.0-6ubuntu14.2",
				EVR: "1.18.0-6ubuntu14.2", Confidence: "inferred",
			},
		},
	}

	adv := models.Advisory{
		ID: "adv-1", VulnID: "CVE-2023-44487", Source: "ubuntu-usn", Ecosystem: "deb",
		Distro: "ubuntu", DistroRelease: "22.04", PackageName: "nginx", SourcePkg: "nginx",
		PURLBase: "pkg:deb/ubuntu/nginx", VersionScheme: "dpkg", FixedVersion: "1.18.0-6ubuntu14.4",
		CVSSScore: 7.5, EPSSScore: 0.94, IsKEV: true, Severity: "critical", Status: "active",
	}

	findings := MatchAdvisoryAgainstFleet(adv, assets, itemsByAsset)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	for _, f := range findings {
		if f.AssetID == "a1" && f.RiskScore < 90 {
			t.Fatalf("expected KEV + internet-exposed exact asset score >= 90, got %d", f.RiskScore)
		}
		if f.AssetID == "a2" && f.RiskScore > 69 {
			t.Fatalf("expected inferred asset risk score capped <= 69, got %d", f.RiskScore)
		}
	}

	notif := BuildBlastRadiusNotification(adv, findings)
	if notif.AffectedCount != 2 {
		t.Fatalf("expected AffectedCount=2, got %d", notif.AffectedCount)
	}
	if notif.Severity != "critical" {
		t.Fatalf("expected KEV blast-radius severity=critical, got %s", notif.Severity)
	}
}
