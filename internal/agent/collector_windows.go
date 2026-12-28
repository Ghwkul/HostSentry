//go:build windows

package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/patchguard/patchguard/internal/models"
)

func collectOSContext() models.AssetContext {
	ctx := models.AssetContext{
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
		// Microsoft keeps ProductName as "Windows 10 ..." in the registry on Windows 11.
		// Any build number >= 22000 is Windows 11.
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
			ubr = hexToDecString(ubr)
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

func collectPackages() ([]models.InventoryItem, string) {
	keys := []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	}

	var items []models.InventoryItem
	seen := make(map[string]bool)
	hadErr := false

	for _, key := range keys {
		out, err := exec.Command("reg", "query", key, "/s").Output()
		if err != nil {
			hadErr = true
			continue
		}
		parsed := parseUninstallRegistry(out)
		for _, it := range parsed {
			dedup := strings.ToLower(it.Ecosystem + "|" + it.Name + "|" + it.Version)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			items = append(items, it)
		}
	}

	// Additional Windows package managers (AppX, Chocolatey, Scoop, Winget)
	addAll := func(extra []models.InventoryItem) {
		for _, it := range extra {
			dedup := strings.ToLower(it.Ecosystem + "|" + it.Name + "|" + it.Version)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			items = append(items, it)
		}
	}
	addAll(collectAppxPackages())
	addAll(collectChocolateyPackages())
	addAll(collectScoopPackages())
	addAll(collectWingetPackages())

	if len(items) == 0 && hadErr {
		return nil, "failed"
	}
	if hadErr {
		return items, "partial"
	}
	return items, "ok"
}

func collectHotfixes() ([]models.InventoryItem, string) {
	out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-HotFix | Select-Object HotFixID,Description,InstalledOn | ConvertTo-Json -Compress",
	).Output()
	if err != nil {
		return nil, "partial"
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return []models.InventoryItem{}, "ok"
	}
	type hotfixEntry struct {
		HotFixID    string `json:"HotFixID"`
		Description string `json:"Description"`
		InstalledOn any    `json:"InstalledOn"`
	}
	var raw []hotfixEntry
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, "partial"
		}
	} else {
		var single hotfixEntry
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, "partial"
		}
		raw = []hotfixEntry{single}
	}

	var items []models.InventoryItem
	seen := make(map[string]bool)
	for _, hf := range raw {
		id := strings.TrimSpace(hf.HotFixID)
		if id == "" {
			continue
		}
		key := strings.ToUpper(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "hotfixes",
			ItemType:       "kb",
			Ecosystem:      "windows_kb",
			Name:           key,
			SourcePkg:      key,
			Version:        key,
			EVR:            key,
			Arch:           runtime.GOARCH,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector":    "get_hotfix",
				"description":  strings.TrimSpace(hf.Description),
				"installed_on": hf.InstalledOn,
			},
		})
	}
	return items, "ok"
}

func collectAppxPackages() []models.InventoryItem {
	out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-AppxPackage | Select-Object Name,Version,Publisher,InstallLocation | ConvertTo-Json -Compress",
	).Output()
	if err != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil
	}
	type appxPkg struct {
		Name            string `json:"Name"`
		Version         string `json:"Version"`
		Publisher       string `json:"Publisher"`
		InstallLocation string `json:"InstallLocation"`
	}
	var raw []appxPkg
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil
		}
	} else {
		var single appxPkg
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil
		}
		raw = []appxPkg{single}
	}
	var items []models.InventoryItem
	for _, p := range raw {
		if p.Name == "" || p.Version == "" || len(items) >= 500 {
			continue
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "appx",
			Name:           strings.TrimSpace(p.Name),
			SourcePkg:      strings.TrimSpace(p.Name),
			Version:        strings.TrimSpace(p.Version),
			EVR:            strings.TrimSpace(p.Version),
			Arch:           runtime.GOARCH,
			InstallPath:    strings.TrimSpace(p.InstallLocation),
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "appx",
				"publisher": strings.TrimSpace(p.Publisher),
			},
		})
	}
	return items
}

func collectChocolateyPackages() []models.InventoryItem {
	libDir := `C:\ProgramData\chocolatey\lib`
	entries, err := os.ReadDir(libDir)
	if err != nil {
		return nil
	}
	var items []models.InventoryItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pkgDir := filepath.Join(libDir, e.Name())
		nuspecPath := filepath.Join(pkgDir, e.Name()+".nuspec")
		name := e.Name()
		ver := ""
		if b, err := os.ReadFile(nuspecPath); err == nil {
			var spec struct {
				Metadata struct {
					ID      string `xml:"id"`
					Version string `xml:"version"`
				} `xml:"metadata"`
			}
			if xml.Unmarshal(b, &spec) == nil {
				if spec.Metadata.ID != "" {
					name = strings.TrimSpace(spec.Metadata.ID)
				}
				ver = strings.TrimSpace(spec.Metadata.Version)
			}
		}
		if ver == "" {
			// Fallback: inspect *.nupkg filename in the lib dir
			if sub, err := os.ReadDir(pkgDir); err == nil {
				prefix := strings.ToLower(e.Name()) + "."
				for _, s := range sub {
					ln := strings.ToLower(s.Name())
					if strings.HasPrefix(ln, prefix) && strings.HasSuffix(ln, ".nupkg") {
						ver = strings.TrimSuffix(s.Name()[len(prefix):], ".nupkg")
						break
					}
				}
			}
		}
		if ver == "" {
			continue
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "choco",
			Name:           name,
			SourcePkg:      name,
			Version:        ver,
			EVR:            ver,
			Arch:           runtime.GOARCH,
			InstallPath:    pkgDir,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "chocolatey"},
		})
	}
	return items
}

func collectScoopPackages() []models.InventoryItem {
	var scoopRoots []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		scoopRoots = append(scoopRoots, filepath.Join(home, "scoop", "apps"))
	}
	if users, err := os.ReadDir(`C:\Users`); err == nil {
		for _, u := range users {
			if u.IsDir() {
				scoopRoots = append(scoopRoots, filepath.Join(`C:\Users`, u.Name(), "scoop", "apps"))
			}
		}
	}
	scoopRoots = append(scoopRoots, `C:\ProgramData\scoop\apps`)

	seen := make(map[string]bool)
	var items []models.InventoryItem
	for _, root := range scoopRoots {
		key := strings.ToLower(root)
		if seen[key] {
			continue
		}
		seen[key] = true
		apps, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, app := range apps {
			if !app.IsDir() {
				continue
			}
			appDir := filepath.Join(root, app.Name())
			vers, err := os.ReadDir(appDir)
			if err != nil {
				continue
			}
			for _, v := range vers {
				if !v.IsDir() || strings.EqualFold(v.Name(), "current") {
					continue
				}
				items = append(items, models.InventoryItem{
					CollectorScope: "os_pkg",
					ItemType:       "os_pkg",
					Ecosystem:      "scoop",
					Name:           app.Name(),
					SourcePkg:      app.Name(),
					Version:        v.Name(),
					EVR:            v.Name(),
					Arch:           runtime.GOARCH,
					InstallPath:    filepath.Join(appDir, v.Name()),
					Confidence:     "exact",
					Metadata:       map[string]any{"collector": "scoop"},
				})
			}
		}
	}
	return items
}

func collectWingetPackages() []models.InventoryItem {
	wingetPath, err := exec.LookPath("winget")
	if err != nil {
		return nil
	}
	out, err := exec.Command(wingetPath, "list", "--disable-interactivity", "--accept-source-agreements").Output()
	if err != nil {
		return nil
	}
	var items []models.InventoryItem
	pastSep := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() && len(items) < 500 {
		line := sc.Text()
		if !pastSep {
			if strings.HasPrefix(strings.TrimSpace(line), "---") {
				pastSep = true
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		// Typical columns: Name | Id | Version | [Available] | [Source]
		// Find first token containing a digit as version hint after Id.
		name := fields[0]
		ver := fields[len(fields)-1]
		if strings.EqualFold(ver, "winget") || strings.EqualFold(ver, "msstore") {
			if len(fields) >= 4 {
				ver = fields[len(fields)-2]
			}
		}
		id := ""
		for i := 1; i < len(fields)-1; i++ {
			if strings.Contains(fields[i], ".") && !strings.ContainsAny(fields[i], "()<>") {
				id = fields[i]
				if i+1 < len(fields) && fields[i+1][0] >= '0' && fields[i+1][0] <= '9' {
					ver = fields[i+1]
				}
				break
			}
		}
		if id != "" {
			name = id
		}
		if name == "" || ver == "" || strings.EqualFold(ver, "Unknown") {
			continue
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "winget",
			Name:           name,
			SourcePkg:      name,
			Version:        ver,
			EVR:            ver,
			Arch:           runtime.GOARCH,
			Confidence:     "inferred",
			Metadata:       map[string]any{"collector": "winget"},
		})
	}
	return items
}

func parseUninstallRegistry(out []byte) []models.InventoryItem {
	var items []models.InventoryItem
	cur := make(map[string]string)

	flush := func() {
		name := strings.TrimSpace(cur["DisplayName"])
		ver := strings.TrimSpace(cur["DisplayVersion"])
		if name != "" && ver != "" {
			installLoc := strings.TrimSpace(cur["InstallLocation"])
			if installLoc == "" {
				installLoc = strings.TrimSpace(cur["UninstallString"])
			}
			items = append(items, models.InventoryItem{
				CollectorScope: "os_pkg",
				ItemType:       "os_pkg",
				Ecosystem:      "windows",
				Name:           name,
				SourcePkg:      name,
				Version:        ver,
				EVR:            ver,
				Arch:           runtime.GOARCH,
				InstallPath:    installLoc,
				Confidence:     "exact",
				Metadata: map[string]any{
					"collector": "windows_registry",
					"publisher": strings.TrimSpace(cur["Publisher"]),
				},
			})
		}
		cur = make(map[string]string)
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "HKEY_") {
			flush()
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(fields[1], "REG_") {
			val := strings.Join(fields[2:], " ")
			cur[fields[0]] = val
		}
	}
	flush()
	return items
}

func parseRegValues(out []byte) map[string]string {
	vals := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(fields[1], "REG_") {
			vals[fields[0]] = strings.Join(fields[2:], " ")
		}
	}
	return vals
}

func hexToDecString(h string) string {
	h = strings.TrimPrefix(strings.ToLower(h), "0x")
	var n uint64
	for _, c := range h {
		n <<= 4
		switch {
		case c >= '0' && c <= '9':
			n |= uint64(c - '0')
		case c >= 'a' && c <= 'f':
			n |= uint64(c-'a') + 10
		default:
			return h
		}
	}
	var buf [20]byte
	i := len(buf)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func collectServices() ([]models.InventoryItem, string) {
	out, err := exec.Command("sc", "query", "type=", "service", "state=", "all").Output()
	if err != nil {
		return nil, "partial"
	}

	var items []models.InventoryItem
	var svcName, state string
	flush := func() {
		if svcName == "" {
			return
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "services",
			ItemType:       "service",
			Ecosystem:      "windows",
			Name:           svcName,
			Version:        state,
			Confidence:     "exact",
			Metadata: map[string]any{
				"state": state,
			},
		})
		svcName, state = "", ""
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "SERVICE_NAME:") {
			flush()
			svcName = strings.TrimSpace(strings.TrimPrefix(line, "SERVICE_NAME:"))
		} else if strings.HasPrefix(line, "STATE") {
			if _, rhs, ok := strings.Cut(line, ":"); ok {
				fields := strings.Fields(rhs)
				if len(fields) >= 2 {
					state = strings.ToLower(fields[1])
				}
			}
		}
	}
	flush()
	return items, "ok"
}

func collectProcesses() ([]models.InventoryItem, string) {
	// Hardcoded read-only CIM query works on Windows 10/11 & Server 2016-2025 (including Win11 25H2 where wmic is removed).
	out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress",
	).Output()
	if err != nil {
		return nil, "partial"
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return []models.InventoryItem{}, "ok"
	}
	type winProc struct {
		ProcessID      int    `json:"ProcessId"`
		Name           string `json:"Name"`
		ExecutablePath string `json:"ExecutablePath"`
		CommandLine    string `json:"CommandLine"`
	}
	var raw []winProc
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, "partial"
		}
	} else {
		var single winProc
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, "partial"
		}
		raw = []winProc{single}
	}

	var items []models.InventoryItem
	seen := make(map[string]bool)
	for _, p := range raw {
		if p.Name == "" || len(items) >= 400 {
			continue
		}
		cmdLine := strings.TrimSpace(p.CommandLine)
		if len(cmdLine) > 240 {
			cmdLine = cmdLine[:240]
		}
		dedup := strings.ToLower(p.Name + "|" + p.ExecutablePath)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "processes",
			ItemType:       "process",
			Ecosystem:      "windows",
			Name:           p.Name,
			Version:        "running",
			InstallPath:    strings.TrimSpace(p.ExecutablePath),
			Confidence:     "exact",
			Metadata: map[string]any{
				"pid":     p.ProcessID,
				"cmdline": cmdLine,
				"state":   "running",
			},
		})
	}
	return items, "ok"
}
