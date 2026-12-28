package agent

import (
	"bufio"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

// AgentVersion is reported in AssetContext and CLI --version output.
const AgentVersion = "0.1.0"

// CollectSystemContext gathers OS, kernel, architecture, IP, and identity metadata.
func CollectSystemContext() models.AssetContext {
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

// CollectPackages gathers native OS packages for the current platform and normalizes fields.
func CollectPackages() ([]models.InventoryItem, string) {
	raw, status := collectPackages()
	now := time.Now().UTC()
	out := make([]models.InventoryItem, 0, len(raw))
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

// CollectServices gathers listening/active services and normalizes fields.
func CollectServices() ([]models.InventoryItem, string) {
	raw, status := collectServices()
	now := time.Now().UTC()
	out := make([]models.InventoryItem, 0, len(raw))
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

// CollectProcesses gathers currently running processes with executable paths, PIDs, and command lines.
func CollectProcesses() ([]models.InventoryItem, string) {
	raw, status := collectProcesses()
	now := time.Now().UTC()
	out := make([]models.InventoryItem, 0, len(raw))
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

// CollectHotfixes gathers OS security hotfixes / KBs (Windows; empty on Unix/macOS).
func CollectHotfixes() ([]models.InventoryItem, string) {
	raw, status := collectHotfixes()
	now := time.Now().UTC()
	out := make([]models.InventoryItem, 0, len(raw))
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
			it.Ecosystem = runtime.GOOS + "_kb"
		}
		if it.Version == "" {
			it.Version = it.Name
		}
		if it.EVR == "" {
			it.EVR = it.Version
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

func buildPURLBase(ecosystem, name string) string {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return ""
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	switch eco {
	case "deb", "dpkg":
		return "pkg:deb/" + url.PathEscape(clean)
	case "rpm":
		return "pkg:rpm/" + url.PathEscape(clean)
	case "apk":
		return "pkg:apk/" + url.PathEscape(clean)
	case "npm":
		return "pkg:npm/" + url.PathEscape(clean)
	case "maven", "gradle":
		return "pkg:maven/" + clean
	case "pypi":
		return "pkg:pypi/" + url.PathEscape(strings.ToLower(clean))
	case "golang", "go":
		return "pkg:golang/" + clean
	case "nuget":
		return "pkg:nuget/" + url.PathEscape(strings.ToLower(clean))
	case "cargo":
		return "pkg:cargo/" + url.PathEscape(clean)
	case "composer":
		return "pkg:composer/" + clean
	case "gem":
		return "pkg:gem/" + url.PathEscape(clean)
	case "pkg":
		return "pkg:freebsd/" + url.PathEscape(clean)
	case "brew":
		return "pkg:brew/" + url.PathEscape(clean)
	case "snap":
		return "pkg:generic/snap/" + url.PathEscape(strings.ToLower(clean))
	case "flatpak":
		return "pkg:generic/flatpak/" + url.PathEscape(strings.ToLower(clean))
	case "macos_app":
		return "pkg:generic/macos-app/" + url.PathEscape(strings.ToLower(clean))
	case "appx":
		return "pkg:generic/appx/" + url.PathEscape(strings.ToLower(clean))
	case "choco", "chocolatey":
		return "pkg:generic/chocolatey/" + url.PathEscape(strings.ToLower(clean))
	case "scoop":
		return "pkg:generic/scoop/" + url.PathEscape(strings.ToLower(clean))
	case "winget":
		return "pkg:generic/winget/" + url.PathEscape(strings.ToLower(clean))
	case "windows_kb":
		return "pkg:generic/windows-kb/" + url.PathEscape(strings.ToLower(clean))
	case "windows", "msi":
		return "pkg:generic/windows/" + url.PathEscape(strings.ToLower(clean))
	default:
		return "pkg:generic/" + url.PathEscape(strings.ToLower(clean))
	}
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
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		out[strings.TrimSpace(k)] = v
	}
	return out
}
