package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxHashFileBytes = 16 << 20 // 16 MiB

// SyftDocument represents the subset of Anchore Syft JSON output needed by PatchGuard.
type SyftDocument struct {
	Artifacts  []SyftArtifact `json:"artifacts"`
	Descriptor SyftDescriptor `json:"descriptor"`
}

type SyftDescriptor struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type SyftArtifact struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Type      string         `json:"type"`
	FoundBy   string         `json:"foundBy"`
	Locations []SyftLocation `json:"locations"`
	Licenses  []SyftLicense  `json:"licenses"`
	Language  string         `json:"language"`
	CPEs      []string       `json:"cpes"`
	PURL      string         `json:"purl"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type SyftLocation struct {
	Path        string `json:"path"`
	AccessPath  string `json:"accessPath"`
	LayerID     string `json:"layerID"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type SyftLicense struct {
	Value string `json:"value"`
	SPDX  string `json:"spdxExpression"`
}

// FindSyftBinary locates a local Syft binary via explicit path, env var,
// the agent's own directory, or PATH.
func FindSyftBinary(explicit string) (string, bool) {
	candidates := []string{}
	if s := strings.TrimSpace(explicit); s != "" {
		candidates = append(candidates, s)
	}
	if env := strings.TrimSpace(os.Getenv("PATCHGUARD_SYFT_BIN")); env != "" {
		candidates = append(candidates, env)
	}

	exeName := "syft"
	if runtime.GOOS == "windows" {
		exeName = "syft.exe"
	}
	if self, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(self), exeName))
	}

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, true
		}
	}

	if p, err := exec.LookPath("syft"); err == nil {
		return p, true
	}
	return "", false
}

// DefaultExcludeGlobs returns read-only exclusions preventing Syft from traversing
// virtual filesystems, container layers, temp caches, and Windows servicing stores.
func DefaultExcludeGlobs() []string {
	if runtime.GOOS == "windows" {
		return []string{
			"**/Windows/WinSxS/**",
			"**/Windows/System32/DriverStore/**",
			"**/$Recycle.Bin/**",
			"**/System Volume Information/**",
			"**/AppData/Local/Temp/**",
			"**/docker/**",
			"**/containerd/**",
			"**/overlay2/**",
			"**/.git/**",
		}
	}
	return []string{
		"/proc/**",
		"/sys/**",
		"/dev/**",
		"/run/**",
		"/tmp/**",
		"/var/lib/docker/**",
		"/var/lib/containerd/**",
		"**/overlay2/**",
		"**/.git/**",
	}
}

// RunSyftScan invokes `syft scan <target> -o json` across one or more target directories
// and normalizes artifacts into PatchGuard InventoryItem records.
func RunSyftScan(ctx context.Context, syftBin string, targets []string, maxItems int) ([]InventoryItem, string, error) {
	if maxItems <= 0 {
		maxItems = 50000
	}
	if len(targets) == 0 {
		return nil, "ok", nil
	}

	excludes := DefaultExcludeGlobs()
	var combined []InventoryItem
	seen := make(map[string]bool)
	hadErr := false

	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, err := os.Stat(target); err != nil {
			hadErr = true
			continue
		}

		args := []string{"scan", "dir:" + target, "-o", "json", "-q"}
		for _, g := range excludes {
			args = append(args, "--exclude", g)
		}

		scanCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		cmd := exec.CommandContext(scanCtx, syftBin, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		cancel()

		if err != nil {
			hadErr = true
			if ctx.Err() != nil {
				return combined, "partial", ctx.Err()
			}
			continue
		}

		items, parseErr := ParseSyftJSON(stdout.Bytes(), maxItems-len(combined))
		if parseErr != nil {
			hadErr = true
			continue
		}

		for _, it := range items {
			dedup := strings.ToLower(it.Ecosystem) + "|" + strings.ToLower(it.Name) + "|" + it.Version + "|" + it.InstallPath
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			combined = append(combined, it)
			if len(combined) >= maxItems {
				return combined, "partial", fmt.Errorf("syft scan reached max-items limit (%d)", maxItems)
			}
		}
	}

	if len(combined) == 0 && hadErr {
		return nil, "failed", fmt.Errorf("syft scan failed for all target(s)")
	}
	if hadErr {
		return combined, "partial", nil
	}
	return combined, "ok", nil
}

// ParseSyftJSON converts raw Anchore Syft JSON output into normalized InventoryItems.
func ParseSyftJSON(data []byte, maxItems int) ([]InventoryItem, error) {
	var doc SyftDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode syft json: %w", err)
	}
	if maxItems <= 0 {
		maxItems = 50000
	}

	now := time.Now().UTC()
	out := make([]InventoryItem, 0, minInt(len(doc.Artifacts), maxItems))
	seen := make(map[string]bool)

	for _, art := range doc.Artifacts {
		name := strings.TrimSpace(art.Name)
		if name == "" {
			continue
		}
		eco := normalizeSyftEcosystem(art.Type, art.Language)
		ver := strings.TrimSpace(art.Version)
		if ver == "" {
			ver = "unknown"
		}

		installPath := ""
		if len(art.Locations) > 0 {
			installPath = strings.TrimSpace(art.Locations[0].Path)
			if installPath == "" {
				installPath = strings.TrimSpace(art.Locations[0].AccessPath)
			}
		}

		dedup := strings.ToLower(eco) + "|" + strings.ToLower(name) + "|" + ver + "|" + installPath
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		purlBase := stripPURLVersion(art.PURL)
		if purlBase == "" {
			purlBase = buildPURLBase(eco, name)
		}

		sha := ""
		if installPath != "" {
			sha = hashFileBounded(installPath)
		}

		meta := map[string]any{
			"found_by":  art.FoundBy,
			"syft_type": art.Type,
			"scanner":   "syft",
		}
		if doc.Descriptor.Version != "" {
			meta["syft_version"] = doc.Descriptor.Version
		}
		if art.Language != "" {
			meta["language"] = art.Language
		}
		if len(art.CPEs) > 0 {
			meta["cpes"] = art.CPEs
		}
		if len(art.Licenses) > 0 {
			lics := make([]string, 0, len(art.Licenses))
			for _, l := range art.Licenses {
				if l.SPDX != "" {
					lics = append(lics, l.SPDX)
				} else if l.Value != "" {
					lics = append(lics, l.Value)
				}
			}
			if len(lics) > 0 {
				meta["licenses"] = lics
			}
		}

		conf := "exact"
		if ver == "unknown" {
			conf = "unknown"
		}

		out = append(out, InventoryItem{
			CollectorScope: "sbom",
			ItemKey:        MakeItemKey("sbom_pkg", eco, name, "", installPath),
			ItemType:       "sbom_pkg",
			Ecosystem:      eco,
			Name:           name,
			SourcePkg:      name,
			PURLBase:       purlBase,
			Version:        ver,
			EVR:            ver,
			InstallPath:    installPath,
			Confidence:     conf,
			SHA256:         sha,
			Metadata:       meta,
			UpdatedAt:      now,
		})

		if len(out) >= maxItems {
			break
		}
	}

	return out, nil
}

func normalizeSyftEcosystem(syftType, lang string) string {
	switch strings.ToLower(strings.TrimSpace(syftType)) {
	case "deb":
		return "deb"
	case "rpm":
		return "rpm"
	case "apk":
		return "apk"
	case "npm":
		return "npm"
	case "python":
		return "pypi"
	case "java-archive", "jenkins-plugin":
		return "maven"
	case "go-module":
		return "golang"
	case "dotnet":
		return "nuget"
	case "rust-crate":
		return "cargo"
	case "php-composer":
		return "composer"
	case "gem":
		return "gem"
	case "cocoapods":
		return "cocoapods"
	case "binary":
		return "binary"
	case "homebrew":
		return "brew"
	case "msrc-kb":
		return "windows-kb"
	default:
		if l := strings.ToLower(strings.TrimSpace(lang)); l != "" {
			return l
		}
		if t := strings.ToLower(strings.TrimSpace(syftType)); t != "" {
			return t
		}
		return "generic"
	}
}

func hashFileBounded(path string) string {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > maxHashFileBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashFileBytes)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
