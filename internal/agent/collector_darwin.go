//go:build darwin

package agent

import (
	"bufio"
	"bytes"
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
		OSFamily: "darwin",
		Distro:   "macos",
		Arch:     runtime.GOARCH,
	}

	if out, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
		ctx.DistroRelease = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("sw_vers", "-buildVersion").Output(); err == nil {
		ctx.OSBuildUBR = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("uname", "-r").Output(); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(out))
	}
	return ctx
}

func collectPackages() ([]models.InventoryItem, string) {
	var items []models.InventoryItem
	hadErr := false

	// 1. Homebrew Cellar (fast direct FS read, no shell-out)
	for _, cellar := range []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"} {
		entries, err := os.ReadDir(cellar)
		if err != nil {
			continue
		}
		for _, pkg := range entries {
			if !pkg.IsDir() {
				continue
			}
			vers, err := os.ReadDir(filepath.Join(cellar, pkg.Name()))
			if err != nil {
				continue
			}
			for _, v := range vers {
				if !v.IsDir() {
					continue
				}
				items = append(items, models.InventoryItem{
					CollectorScope: "os_pkg",
					ItemType:       "os_pkg",
					Ecosystem:      "brew",
					Name:           pkg.Name(),
					SourcePkg:      pkg.Name(),
					Version:        v.Name(),
					EVR:            v.Name(),
					Arch:           runtime.GOARCH,
					InstallPath:    filepath.Join(cellar, pkg.Name(), v.Name()),
					Confidence:     "exact",
					Metadata: map[string]any{
						"collector": "homebrew",
					},
				})
			}
		}
	}

	// 2. macOS pkgutil receipts (bounded lookup)
	if out, err := exec.Command("pkgutil", "--pkgs").Output(); err != nil {
		hadErr = true
	} else {
		scanner := bufio.NewScanner(bytes.NewReader(out))
		count := 0
		for scanner.Scan() && count < 300 {
			pkgID := strings.TrimSpace(scanner.Text())
			if pkgID == "" {
				continue
			}
			count++
			ver := "unknown"
			if info, err := exec.Command("pkgutil", "--pkg-info", pkgID).Output(); err == nil {
				isc := bufio.NewScanner(bytes.NewReader(info))
				for isc.Scan() {
					line := isc.Text()
					if strings.HasPrefix(line, "version:") {
						ver = strings.TrimSpace(strings.TrimPrefix(line, "version:"))
						break
					}
				}
			}
			items = append(items, models.InventoryItem{
				CollectorScope: "os_pkg",
				ItemType:       "os_pkg",
				Ecosystem:      "pkgutil",
				Name:           pkgID,
				SourcePkg:      pkgID,
				Version:        ver,
				EVR:            ver,
				Arch:           runtime.GOARCH,
				Confidence:     "exact",
				Metadata: map[string]any{
					"collector": "pkgutil",
				},
			})
		}
	}

	// 3. macOS Application bundles (/Applications/*.app/Contents/Info.plist)
	items = append(items, collectMacOSApps()...)

	if len(items) == 0 && hadErr {
		return nil, "failed"
	}
	if hadErr {
		return items, "partial"
	}
	return items, "ok"
}

func collectHotfixes() ([]models.InventoryItem, string) {
	return []models.InventoryItem{}, "ok"
}

func collectMacOSApps() []models.InventoryItem {
	appDirs := []string{"/Applications"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		appDirs = append(appDirs, filepath.Join(home, "Applications"))
	}

	var items []models.InventoryItem
	seen := make(map[string]bool)
	for _, dir := range appDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			appPath := filepath.Join(dir, e.Name())
			plistPath := filepath.Join(appPath, "Contents", "Info.plist")
			vals := parseXMLPlistStrings(plistPath)
			ver := vals["CFBundleShortVersionString"]
			if ver == "" {
				ver = vals["CFBundleVersion"]
			}
			if ver == "" {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".app")
			if bid := vals["CFBundleIdentifier"]; bid != "" {
				name = bid
			}
			dedup := strings.ToLower(name + "|" + ver)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			items = append(items, models.InventoryItem{
				CollectorScope: "os_pkg",
				ItemType:       "os_pkg",
				Ecosystem:      "macos_app",
				Name:           name,
				SourcePkg:      strings.TrimSuffix(e.Name(), ".app"),
				Version:        ver,
				EVR:            ver,
				Arch:           runtime.GOARCH,
				InstallPath:    appPath,
				Confidence:     "exact",
				Metadata: map[string]any{
					"collector":   "info_plist",
					"bundle_name": vals["CFBundleName"],
				},
			})
		}
	}
	return items
}

func parseXMLPlistStrings(path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 1024*1024 {
		return nil
	}
	out := make(map[string]string)
	dec := xml.NewDecoder(bytes.NewReader(data))
	var curKey string
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "dict" {
				depth++
			} else if depth == 1 && t.Name.Local == "key" {
				var k string
				if dec.DecodeElement(&k, &t) == nil {
					curKey = strings.TrimSpace(k)
				}
			} else if depth == 1 && curKey != "" && t.Name.Local == "string" {
				var v string
				if dec.DecodeElement(&v, &t) == nil {
					out[curKey] = strings.TrimSpace(v)
				}
				curKey = ""
			} else if depth == 1 && curKey != "" {
				curKey = ""
			}
		case xml.EndElement:
			if t.Name.Local == "dict" {
				depth--
			}
		}
	}
	return out
}

func collectServices() ([]models.InventoryItem, string) {
	out, err := exec.Command("launchctl", "list").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []models.InventoryItem
	scanner := bufio.NewScanner(bytes.NewReader(out))
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		state := "loaded"
		if fields[0] != "-" {
			state = "running"
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "services",
			ItemType:       "service",
			Ecosystem:      "darwin",
			Name:           fields[2],
			Version:        state,
			Confidence:     "exact",
			Metadata: map[string]any{
				"pid": fields[0],
			},
		})
	}
	return items, "ok"
}

func collectProcesses() ([]models.InventoryItem, string) {
	out, err := exec.Command("ps", "-eo", "pid=,comm=,args=").Output()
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
		name := filepath.Base(comm)
		dedup := strings.ToLower(name + "|" + comm)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "processes",
			ItemType:       "process",
			Ecosystem:      "darwin",
			Name:           name,
			Version:        "running",
			InstallPath:    comm,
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
