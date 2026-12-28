package agent

import (
	"context"
	"encoding/json"
	"log"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var validPackageNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+:-]{0,127}$`)

type patchPackagesPayload struct {
	CampaignID string   `json:"campaign_id"`
	Packages   []string `json:"packages"`
}

// ExecuteDeclarativePatch runs strictly allowlisted package-manager upgrades (no shell, no arbitrary commands).
func ExecuteDeclarativePatch(ctx context.Context, payload map[string]any) {
	b, err := json.Marshal(payload)
	if err != nil {
		log.Printf("[patch] invalid payload: %v", err)
		return
	}
	var p patchPackagesPayload
	if err := json.Unmarshal(b, &p); err != nil {
		log.Printf("[patch] invalid payload: %v", err)
		return
	}
	var safePkgs []string
	for _, pkg := range p.Packages {
		pkg = strings.TrimSpace(pkg)
		if validPackageNameRe.MatchString(pkg) {
			safePkgs = append(safePkgs, pkg)
		} else {
			log.Printf("[patch] rejected unsafe package identifier %q", pkg)
		}
	}
	if len(safePkgs) == 0 {
		return
	}

	pCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("apt-get"); err == nil {
			args := append([]string{"install", "-y", "--only-upgrade"}, safePkgs...)
			out, err := exec.CommandContext(pCtx, "apt-get", args...).CombinedOutput()
			log.Printf("[patch] apt-get campaign=%s err=%v output=%s", p.CampaignID, err, truncateLog(string(out)))
			return
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			args := append([]string{"upgrade", "-y"}, safePkgs...)
			out, err := exec.CommandContext(pCtx, "dnf", args...).CombinedOutput()
			log.Printf("[patch] dnf campaign=%s err=%v output=%s", p.CampaignID, err, truncateLog(string(out)))
			return
		}
		if _, err := exec.LookPath("apk"); err == nil {
			args := append([]string{"upgrade"}, safePkgs...)
			out, err := exec.CommandContext(pCtx, "apk", args...).CombinedOutput()
			log.Printf("[patch] apk campaign=%s err=%v output=%s", p.CampaignID, err, truncateLog(string(out)))
			return
		}
	case "windows":
		if _, err := exec.LookPath("winget"); err == nil {
			for _, pkg := range safePkgs {
				out, err := exec.CommandContext(pCtx, "winget", "upgrade", "--name", pkg, "--silent", "--accept-package-agreements", "--accept-source-agreements").CombinedOutput()
				log.Printf("[patch] winget pkg=%s err=%v output=%s", pkg, err, truncateLog(string(out)))
			}
			return
		}
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			args := append([]string{"upgrade"}, safePkgs...)
			out, err := exec.CommandContext(pCtx, "brew", args...).CombinedOutput()
			log.Printf("[patch] brew campaign=%s err=%v output=%s", p.CampaignID, err, truncateLog(string(out)))
			return
		}
	}
	log.Printf("[patch] no supported package manager found on %s", runtime.GOOS)
}

func truncateLog(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}
