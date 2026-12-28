//go:build freebsd

package agent

import (
	"bufio"
	"bytes"
	"os/exec"
	"runtime"
	"strings"

	"github.com/patchguard/patchguard/internal/models"
)

func collectOSContext() models.AssetContext {
	ctx := models.AssetContext{
		OSFamily: "freebsd",
		Distro:   "freebsd",
		Arch:     runtime.GOARCH,
	}

	if out, err := exec.Command("freebsd-version", "-u").Output(); err == nil {
		ctx.DistroRelease = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("freebsd-version", "-k").Output(); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(out))
	}
	return ctx
}

func collectPackages() ([]models.InventoryItem, string) {
	out, err := exec.Command("pkg", "query", "%n\t%v\t%q\t%o").Output()
	if err != nil {
		return nil, "failed"
	}

	var items []models.InventoryItem
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		ver := strings.TrimSpace(fields[1])
		arch := runtime.GOARCH
		if len(fields) >= 3 && strings.TrimSpace(fields[2]) != "" {
			arch = strings.TrimSpace(fields[2])
		}
		origin := name
		if len(fields) >= 4 && strings.TrimSpace(fields[3]) != "" {
			origin = strings.TrimSpace(fields[3])
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "pkg",
			Name:           name,
			SourcePkg:      origin,
			Version:        ver,
			EVR:            ver,
			Arch:           arch,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "freebsd_pkg",
			},
		})
	}
	return items, "ok"
}

func collectServices() ([]models.InventoryItem, string) {
	out, err := exec.Command("service", "-e").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []models.InventoryItem
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		name := line
		if idx := strings.LastIndexByte(line, '/'); idx >= 0 && idx+1 < len(line) {
			name = line[idx+1:]
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "services",
			ItemType:       "service",
			Ecosystem:      "freebsd",
			Name:           name,
			Version:        "enabled",
			InstallPath:    line,
			Confidence:     "exact",
		})
	}
	return items, "ok"
}

func collectHotfixes() ([]models.InventoryItem, string) {
	return []models.InventoryItem{}, "ok"
}

func collectProcesses() ([]models.InventoryItem, string) {
	// Optional procstat -b -a enrichment mapping PID -> full executable binary path.
	binByPID := make(map[string]string)
	if psOut, err := exec.Command("procstat", "-b", "-a").Output(); err == nil {
		psc := bufio.NewScanner(bytes.NewReader(psOut))
		first := true
		for psc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(psc.Text())
			if len(fields) >= 3 && strings.HasPrefix(fields[len(fields)-1], "/") {
				binByPID[fields[0]] = fields[len(fields)-1]
			}
		}
	}

	out, err := exec.Command("ps", "-axo", "pid=,comm=,args=").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []models.InventoryItem
	seen := make(map[string]bool)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() && len(items) < 400 {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid := fields[0]
		comm := fields[1]
		args := strings.Join(fields[2:], " ")
		if len(args) > 240 {
			args = args[:240]
		}
		installPath := comm
		if full, ok := binByPID[pid]; ok && full != "" {
			installPath = full
		}
		dedup := strings.ToLower(comm + "|" + installPath)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "processes",
			ItemType:       "process",
			Ecosystem:      "freebsd",
			Name:           comm,
			Version:        "running",
			InstallPath:    installPath,
			Confidence:     "exact",
			Metadata: map[string]any{
				"pid":     pid,
				"cmdline": args,
				"state":   "running",
			},
		})
	}
	return items, "ok"
}
