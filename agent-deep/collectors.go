package main

import (
	"bufio"
	"os"
	"runtime"
	"strings"
	"time"
)

func CollectSystemContext() AssetContext {
	hostname, _ := os.Hostname()
	ctx := collectOSContext()
	if ctx.Hostname == "" {
		ctx.Hostname = hostname
	}
	if ctx.FQDN == "" {
		ctx.FQDN = hostname
	}
	if ctx.OSFamily == "" {
		ctx.OSFamily = runtime.GOOS
	}
	if ctx.Arch == "" {
		ctx.Arch = runtime.GOARCH
	}
	ctx.IPAddrs = LocalIPs()
	ctx.AgentVersion = AgentVersion
	ctx.Fingerprint = ComputeFingerprint()
	return ctx
}

func CollectPackages() ([]InventoryItem, string) {
	raw, status := collectPackages()
	now := time.Now().UTC()
	out := make([]InventoryItem, 0, len(raw))
	for _, it := range raw {
		if it.Name == "" {
			continue
		}
		if it.CollectorScope == "" {
			it.CollectorScope = "os_pkg"
		}
		if it.ItemType == "" {
			it.ItemType = "os_pkg"
		}
		if it.EVR == "" {
			it.EVR = it.Version
		}
		if it.Version == "" {
			it.Version = it.EVR
		}
		if it.SourcePkg == "" {
			it.SourcePkg = it.Name
		}
		if it.Confidence == "" {
			it.Confidence = "exact"
		}
		if it.PURLBase == "" {
			it.PURLBase = buildPURLBase(it.Ecosystem, it.Name)
		}
		if it.ItemKey == "" {
			it.ItemKey = MakeItemKey(it.ItemType, it.Ecosystem, it.Name, it.Arch, it.InstallPath)
		}
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		it.UpdatedAt = now
		out = append(out, it)
	}
	return out, status
}

func CollectHotfixes() ([]InventoryItem, string) {
	raw, status := collectHotfixes()
	now := time.Now().UTC()
	out := make([]InventoryItem, 0, len(raw))
	for _, it := range raw {
		if it.Name == "" {
			continue
		}
		if it.CollectorScope == "" {
			it.CollectorScope = "hotfixes"
		}
		if it.ItemType == "" {
			it.ItemType = "kb"
		}
		if it.Ecosystem == "" {
			it.Ecosystem = "windows-kb"
		}
		if it.Confidence == "" {
			it.Confidence = "exact"
		}
		if it.ItemKey == "" {
			it.ItemKey = MakeItemKey(it.ItemType, it.Ecosystem, it.Name, it.Arch, it.InstallPath)
		}
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		it.UpdatedAt = now
		out = append(out, it)
	}
	return out, status
}

func CollectServices() ([]InventoryItem, string) {
	raw, status := collectServices()
	now := time.Now().UTC()
	out := make([]InventoryItem, 0, len(raw))
	for _, it := range raw {
		if it.Name == "" {
			continue
		}
		if it.CollectorScope == "" {
			it.CollectorScope = "services"
		}
		if it.ItemType == "" {
			it.ItemType = "service"
		}
		if it.Ecosystem == "" {
			it.Ecosystem = runtime.GOOS
		}
		if it.Confidence == "" {
			it.Confidence = "exact"
		}
		if it.ItemKey == "" {
			it.ItemKey = MakeItemKey(it.ItemType, it.Ecosystem, it.Name, it.Arch, it.InstallPath)
		}
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		it.UpdatedAt = now
		out = append(out, it)
	}
	return out, status
}

func CollectProcesses() ([]InventoryItem, string) {
	raw, status := collectProcesses()
	now := time.Now().UTC()
	out := make([]InventoryItem, 0, len(raw))
	for _, it := range raw {
		if it.Name == "" {
			continue
		}
		if it.CollectorScope == "" {
			it.CollectorScope = "processes"
		}
		if it.ItemType == "" {
			it.ItemType = "process"
		}
		if it.Ecosystem == "" {
			it.Ecosystem = runtime.GOOS
		}
		if it.Version == "" {
			it.Version = "running"
		}
		if it.Confidence == "" {
			it.Confidence = "exact"
		}
		if it.ItemKey == "" {
			it.ItemKey = MakeItemKey(it.ItemType, it.Ecosystem, it.Name, it.Arch, it.InstallPath)
		}
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		it.UpdatedAt = now
		out = append(out, it)
	}
	return out, status
}

func parseKeyValueFile(path string) map[string]string {
	out := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}
