//go:build windows

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func collectOSContext() AssetContext {
	ctx := AssetContext{
		OSFamily: "windows",
		Distro:   "windows",
		Arch:     runtime.GOARCH,
	}

	out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`).Output()
	if err == nil {
		vals := parseRegValues(out)
		prod := strings.TrimSpace(vals["ProductName"])
		build := strings.TrimSpace(vals["CurrentBuild"])
		if build == "" {
			build = strings.TrimSpace(vals["CurrentBuildNumber"])
		}
		// Microsoft retains "Windows 10" in ProductName on Windows 11; build >= 22000 is Windows 11.
		if buildNum := parseDecimalInt(build); buildNum >= 22000 && strings.HasPrefix(prod, "Windows 10") {
			prod = strings.Replace(prod, "Windows 10", "Windows 11", 1)
		}
		if dv := strings.TrimSpace(vals["DisplayVersion"]); dv != "" && prod != "" {
			prod = prod + " " + dv
		}
		if prod != "" {
			ctx.DistroRelease = prod
		}
		ubr := strings.TrimSpace(vals["UBR"])
		if strings.HasPrefix(strings.ToLower(ubr), "0x") {
			if n, err := strconv.ParseUint(ubr[2:], 16, 64); err == nil {
				ubr = strconv.FormatUint(n, 10)
			}
		}
		if build != "" {
			if ubr != "" {
				ctx.OSBuildUBR = build + "." + ubr
			} else {
				ctx.OSBuildUBR = build
			}
			ctx.KernelVersion = ctx.OSBuildUBR
		}
	}
	return ctx
}

func collectPackages() ([]InventoryItem, string) {
	keys := []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	}

	var items []InventoryItem
	seen := map[string]bool{}
	hadErr := false

	for _, key := range keys {
		out, err := exec.Command("reg", "query", key, "/s").Output()
		if err != nil {
			hadErr = true
			continue
		}
		for _, it := range parseUninstallRegistry(out) {
			dedup := strings.ToLower(it.Name) + "|" + it.Version
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			items = append(items, it)
		}
	}

	// Chocolatey packages (read-only directory listing).
	for _, it := range readChocoPackages() {
		dedup := "choco|" + strings.ToLower(it.Name) + "|" + it.Version
		if !seen[dedup] {
			seen[dedup] = true
			items = append(items, it)
		}
	}

	if len(items) == 0 && hadErr {
		return nil, "failed"
	}
	if hadErr {
		return items, "partial"
	}
	return items, "ok"
}

func collectHotfixes() ([]InventoryItem, string) {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-HotFix | Select-Object HotFixID,Description,InstalledOn | ConvertTo-Json -Compress").Output()
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil, "partial"
	}

	type hotfixRow struct {
		HotFixID    string `json:"HotFixID"`
		Description string `json:"Description"`
		InstalledOn any    `json:"InstalledOn"`
	}
	var rows []hotfixRow
	trimmed := bytes.TrimSpace(out)
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, "partial"
		}
	} else {
		var single hotfixRow
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, "partial"
		}
		rows = append(rows, single)
	}

	var items []InventoryItem
	for _, r := range rows {
		id := strings.TrimSpace(r.HotFixID)
		if id == "" {
			continue
		}
		items = append(items, InventoryItem{
			CollectorScope: "hotfixes",
			ItemType:       "kb",
			Ecosystem:      "windows-kb",
			Name:           id,
			SourcePkg:      id,
			Version:        id,
			EVR:            id,
			PURLBase:       "pkg:windows-kb/" + strings.ToLower(id),
			Confidence:     "exact",
			Metadata:       map[string]any{"description": r.Description},
		})
	}
	return items, "ok"
}

func readChocoPackages() []InventoryItem {
	libDir := `C:\ProgramData\chocolatey\lib`
	entries, err := os.ReadDir(libDir)
	if err != nil {
		return nil
	}
	var items []InventoryItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		nupkgDir := filepath.Join(libDir, name)
		sub, err := os.ReadDir(nupkgDir)
		if err != nil {
			continue
		}
		ver := ""
		for _, s := range sub {
			if strings.HasSuffix(strings.ToLower(s.Name()), ".nupkg") {
				base := strings.TrimSuffix(s.Name(), ".nupkg")
				if strings.HasPrefix(strings.ToLower(base), strings.ToLower(name)+".") {
					ver = base[len(name)+1:]
					break
				}
			}
		}
		if ver == "" {
			continue
		}
		items = append(items, InventoryItem{
			Ecosystem:   "chocolatey",
			Name:        name,
			Version:     ver,
			EVR:         ver,
			InstallPath: nupkgDir,
		})
	}
	return items
}

func collectServices() ([]InventoryItem, string) {
	out, err := exec.Command("sc", "query", "type=", "service", "state=", "active").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "SERVICE_NAME:") {
			name := strings.TrimSpace(strings.TrimPrefix(line, "SERVICE_NAME:"))
			if name != "" {
				items = append(items, InventoryItem{
					Name:      name,
					Version:   "running",
					Ecosystem: "windows",
				})
			}
		}
	}
	return items, "ok"
}

func collectProcesses() ([]InventoryItem, string) {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress").Output()
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil, "partial"
	}
	type procRow struct {
		ProcessID      int    `json:"ProcessId"`
		Name           string `json:"Name"`
		ExecutablePath string `json:"ExecutablePath"`
		CommandLine    string `json:"CommandLine"`
	}
	var rows []procRow
	trimmed := bytes.TrimSpace(out)
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, "partial"
		}
	} else {
		var single procRow
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, "partial"
		}
		rows = append(rows, single)
	}
	var items []InventoryItem
	for _, r := range rows {
		if r.Name == "" {
			continue
		}
		cmd := r.CommandLine
		if len(cmd) > 256 {
			cmd = cmd[:256]
		}
		items = append(items, InventoryItem{
			Name:        r.Name,
			Version:     "running",
			InstallPath: r.ExecutablePath,
			Metadata:    map[string]any{"pid": r.ProcessID, "cmdline": cmd},
		})
		if len(items) >= 2000 {
			break
		}
	}
	return items, "ok"
}

func parseRegValues(out []byte) map[string]string {
	vals := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(fields[1], "REG_") {
			idx := strings.Index(line, fields[1])
			vals[fields[0]] = strings.TrimSpace(line[idx+len(fields[1]):])
		}
	}
	return vals
}

func parseUninstallRegistry(out []byte) []InventoryItem {
	var items []InventoryItem
	cur := map[string]string{}
	flush := func() {
		name := strings.TrimSpace(cur["DisplayName"])
		ver := strings.TrimSpace(cur["DisplayVersion"])
		if name != "" && ver != "" {
			items = append(items, InventoryItem{
				Ecosystem:   "windows",
				Name:        name,
				Version:     ver,
				EVR:         ver,
				InstallPath: strings.TrimSpace(cur["InstallLocation"]),
			})
		}
		cur = map[string]string{}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "HKEY_") {
			flush()
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(fields[1], "REG_") {
			idx := strings.Index(line, fields[1])
			cur[fields[0]] = strings.TrimSpace(line[idx+len(fields[1]):])
		}
	}
	flush()
	return items
}

func parseDecimalInt(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func defaultScanRoots() []string {
	var roots []string
	for letter := 'C'; letter <= 'Z'; letter++ {
		drive := string(letter) + `:\`
		if info, err := os.Stat(drive); err == nil && info.IsDir() {
			roots = append(roots, drive)
		}
	}
	if len(roots) == 0 {
		roots = []string{`C:\`}
	}
	return roots
}
