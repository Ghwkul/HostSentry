//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func collectOSContext() AssetContext {
	ctx := AssetContext{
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

func collectHotfixes() ([]InventoryItem, string) {
	return nil, "ok"
}

func collectPackages() ([]InventoryItem, string) {
	var items []InventoryItem
	seen := map[string]bool{}

	// Homebrew Cellar (fast direct dir read).
	for _, cellar := range []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"} {
		entries, err := os.ReadDir(cellar)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			vers, err := os.ReadDir(filepath.Join(cellar, e.Name()))
			if err != nil {
				continue
			}
			for _, v := range vers {
				if v.IsDir() {
					key := "brew|" + e.Name() + "|" + v.Name()
					if !seen[key] {
						seen[key] = true
						items = append(items, InventoryItem{
							Ecosystem:   "brew",
							Name:        e.Name(),
							Version:     v.Name(),
							EVR:         v.Name(),
							InstallPath: filepath.Join(cellar, e.Name(), v.Name()),
						})
					}
				}
			}
		}
	}

	// /Applications/*.app bundle metadata.
	if apps, err := os.ReadDir("/Applications"); err == nil {
		for _, a := range apps {
			if !strings.HasSuffix(a.Name(), ".app") {
				continue
			}
			plist := filepath.Join("/Applications", a.Name(), "Contents", "Info.plist")
			if out, err := exec.Command("defaults", "read", plist, "CFBundleShortVersionString").Output(); err == nil {
				ver := strings.TrimSpace(string(out))
				if ver != "" {
					name := strings.TrimSuffix(a.Name(), ".app")
					items = append(items, InventoryItem{
						Ecosystem:   "macos-app",
						Name:        name,
						Version:     ver,
						EVR:         ver,
						InstallPath: filepath.Join("/Applications", a.Name()),
					})
				}
			}
		}
	}

	return items, "ok"
}

func collectServices() ([]InventoryItem, string) {
	out, err := exec.Command("launchctl", "list").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[0] != "-" {
			items = append(items, InventoryItem{
				Name:      fields[2],
				Version:   "running",
				Ecosystem: "darwin",
				Metadata:  map[string]any{"pid": fields[0]},
			})
		}
	}
	return items, "ok"
}

func collectProcesses() ([]InventoryItem, string) {
	out, err := exec.Command("ps", "-axo", "pid=,comm=,args=").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		cmd := ""
		if len(fields) > 2 {
			cmd = strings.Join(fields[2:], " ")
			if len(cmd) > 256 {
				cmd = cmd[:256]
			}
		}
		items = append(items, InventoryItem{
			Name:        filepath.Base(fields[1]),
			Version:     "running",
			InstallPath: fields[1],
			Metadata:    map[string]any{"pid": fields[0], "cmdline": cmd},
		})
		if len(items) >= 2000 {
			break
		}
	}
	return items, "ok"
}

func defaultScanRoots() []string {
	return []string{"/"}
}
