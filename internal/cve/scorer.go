package cve

import (
	"math"
	"strings"

	"github.com/patchguard/patchguard/internal/models"
)

// ComputeRiskScore calculates an explainable 0-100 composite risk score combining:
//   - Base CVSS severity (0-30)
//   - Threat intelligence / exploitability: CISA KEV + EPSS curve (0-30)
//   - Asset context: criticality, environment, internet exposure (0-30)
//   - KEV floor guarantee for exact-confidence matches
//   - Confidence caps so Inferred/Unknown matches never flood P0/P1 pages
func ComputeRiskScore(adv models.Advisory, asset models.Asset, confidence string) int {
	// 1. Base CVSS component (0-30).
	cvss := adv.CVSSScore
	if cvss < 0 {
		cvss = 0
	} else if cvss > 10 {
		cvss = 10
	}
	baseScore := cvss * 3.0

	// 2. Threat intelligence / exploitability (0-30).
	var threatScore float64
	if adv.IsKEV {
		threatScore = 30.0
	} else {
		epss := adv.EPSSScore
		if epss < 0 {
			epss = 0
		} else if epss > 1 {
			epss = 1
		}
		switch {
		case epss >= 0.5:
			threatScore = 22.0 + ((epss-0.5)/0.5)*8.0
		case epss >= 0.1:
			threatScore = 12.0 + ((epss-0.1)/0.4)*10.0
		case epss >= 0.01:
			threatScore = 4.0 + ((epss-0.01)/0.09)*8.0
		default:
			threatScore = (epss / 0.01) * 4.0
		}
	}

	// 3. Asset context (0-30).
	crit := asset.Criticality
	if crit <= 0 {
		crit = 3
	} else if crit > 5 {
		crit = 5
	}
	ctxScore := float64(crit) * 3.0 // 3..15

	switch strings.ToLower(strings.TrimSpace(asset.Env)) {
	case "prod", "production":
		ctxScore += 5.0
	case "staging", "uat", "preprod":
		ctxScore += 2.0
	}
	if asset.InternetExposed {
		ctxScore += 10.0
	}
	if ctxScore > 30.0 {
		ctxScore = 30.0
	}

	// 4. Small hygiene bump for KEV or ultra-critical CVSS >= 9.0.
	mod := 0.0
	if adv.IsKEV && asset.InternetExposed {
		mod = 10.0
	} else if cvss >= 9.0 {
		mod = 5.0
	}

	total := int(math.Round(baseScore + threatScore + ctxScore + mod))

	conf := strings.ToLower(strings.TrimSpace(confidence))
	if conf == "" {
		conf = "exact"
	}

	// Apply KEV priority floor only for verified exact matches.
	if adv.IsKEV && conf == "exact" {
		if asset.InternetExposed && total < 90 {
			total = 90
		} else if total < 80 {
			total = 80
		}
	}

	// Confidence caps prevent alert fatigue from inferred/unknown inventory.
	switch conf {
	case "inferred":
		if total > 69 {
			total = 69
		}
	case "unknown":
		if total > 29 {
			total = 29
		}
	}

	if total < 0 {
		return 0
	}
	if total > 100 {
		return 100
	}
	return total
}

// ScoreToSeverity maps a 0-100 composite risk score to a normalized severity label.
func ScoreToSeverity(score int) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	case score >= 40:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "info"
	}
}
