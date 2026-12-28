//go:build linux

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func collectOSContext() AssetContext {
	ctx := AssetContext{
		OSFamily: "linux",
		Arch:     runtime.GOARCH,
	}
	osRelease := parseKeyValueFile("/etc/os-release")
	ctx.Distro = strings.ToLower(osRelease["ID"])
	ctx.DistroRelease = osRelease["VERSION_ID"]
	if ctx.Distro == "" {
		ctx.Distro = "linux"
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(b))
	}
	return ctx
}

func collectHotfixes() ([]InventoryItem, string) {
	return nil, "ok"
}

func collectPackages() ([]InventoryItem, string) {
	var items []InventoryItem
	status := "ok"

	if dpkg, ok := readDpkgPackages(); ok {
		items = append(items, dpkg...)
	} else if apk, ok := readAPKPackages(); ok {
		items = append(items, apk...)
	} else if rpm, err := readRPMPackages(); err == nil {
		items = append(items, rpm...)
	} else {
		status = "partial"
	}

	items = append(items, readSnapPackages()...)
	return items, status
}

func readDpkgPackages() ([]InventoryItem, bool) {
	f, err := os.Open("/var/lib/dpkg/status")
	if err != nil {
		return nil, false
	}
	defer f.Close()

	var items []InventoryItem
	cur := map[string]string{}
	flush := func() {
		status := cur["Status"]
		if cur["Package"] != "" && strings.Contains(status, "install ok installed") {
			src := cur["Source"]
			if src != "" {
				if idx := strings.IndexByte(src, ' '); idx > 0 {
					src = src[:idx]
				}
			} else {
				src = cur["Package"]
			}
			ver := cur["Version"]
			items = append(items, InventoryItem{
				Ecosystem: "deb",
				Name:      cur["Package"],
				SourcePkg: src,
				Version:   ver,
				EVR:       ver,
				Arch:      cur["Architecture"],
			})
		}
		cur = map[string]string{}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	flush()
	return items, true
}

func readAPKPackages() ([]InventoryItem, bool) {
	f, err := os.Open("/lib/apk/db/installed")
	if err != nil {
		return nil, false
	}
	defer f.Close()

	var items []InventoryItem
	cur := map[string]string{}
	flush := func() {
		if cur["P"] != "" && cur["V"] != "" {
			src := cur["o"]
			if src == "" {
				src = cur["P"]
			}
			items = append(items, InventoryItem{
				Ecosystem: "apk",
				Name:      cur["P"],
				SourcePkg: src,
				Version:   cur["V"],
				EVR:       cur["V"],
				Arch:      cur["A"],
			})
		}
		cur = map[string]string{}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) >= 2 && line[1] == ':' {
			cur[line[:1]] = strings.TrimSpace(line[2:])
		}
	}
	flush()
	return items, true
}

func readRPMPackages() ([]InventoryItem, error) {
	out, err := exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n").Output()
	if err != nil {
		return nil, err
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 3 || parts[0] == "" {
			continue
		}
		evr := strings.TrimPrefix(parts[1], "0:")
		src := parts[0]
		if len(parts) >= 4 && parts[3] != "" && parts[3] != "(none)" {
			s := parts[3]
			if idx := strings.LastIndexByte(s, '-'); idx > 0 {
				if idx2 := strings.LastIndexByte(s[:idx], '-'); idx2 > 0 {
					src = s[:idx2]
				}
			}
		}
		items = append(items, InventoryItem{
			Ecosystem: "rpm",
			Name:      parts[0],
			SourcePkg: src,
			Version:   evr,
			EVR:       evr,
			Arch:      parts[2],
		})
	}
	return items, nil
}

func readSnapPackages() []InventoryItem {
	out, err := exec.Command("snap", "list").Output()
	if err != nil {
		return nil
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
		if len(fields) >= 2 {
			items = append(items, InventoryItem{
				Ecosystem:   "snap",
				Name:        fields[0],
				Version:     fields[1],
				EVR:         fields[1],
				InstallPath: "/snap/" + fields[0] + "/current",
			})
		}
	}
	return items
}

func collectServices() ([]InventoryItem, string) {
	var items []InventoryItem
	seen := map[string]bool{}
	for _, entry := range []struct {
		path  string
		proto string
	}{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp6"},
	} {
		f, err := os.Open(entry.path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			_, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			port, err := strconv.ParseInt(portHex, 16, 32)
			if err != nil {
				continue
			}
			key := fmt.Sprintf("%s:%d", entry.proto, port)
			if seen[key] {
				continue
			}
			seen[key] = true
			items = append(items, InventoryItem{
				Name:      key,
				Version:   "listening",
				Ecosystem: "linux",
				Metadata:  map[string]any{"proto": entry.proto, "port": port},
			})
		}
		f.Close()
	}
	return items, "ok"
}

func collectProcesses() ([]InventoryItem, string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, "failed"
	}
	var items []InventoryItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		exe, _ := os.Readlink(filepath.Join("/proc", pid, "exe"))
		commBytes, _ := os.ReadFile(filepath.Join("/proc", pid, "comm"))
		comm := strings.TrimSpace(string(commBytes))
		if comm == "" && exe == "" {
			continue
		}
		stale := strings.HasSuffix(exe, " (deleted)")
		cleanExe := strings.TrimSuffix(exe, " (deleted)")
		cmdBytes, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
		if len(cmdline) > 256 {
			cmdline = cmdline[:256]
		}
		name := comm
		if name == "" {
			name = filepath.Base(cleanExe)
		}
		items = append(items, InventoryItem{
			Name:         name,
			Version:      "running",
			InstallPath:  cleanExe,
			RunningStale: stale,
			Metadata:     map[string]any{"pid": pid, "cmdline": cmdline},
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
