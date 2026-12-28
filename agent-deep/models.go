package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// AgentVersion is reported in AssetContext and --version output.
const AgentVersion = "0.2.0-deep"

// AssetContext matches PatchGuard central server models.AssetContext verbatim.
type AssetContext struct {
	Hostname      string   `json:"hostname"`
	FQDN          string   `json:"fqdn"`
	OSFamily      string   `json:"os_family"`
	Distro        string   `json:"distro"`
	DistroRelease string   `json:"distro_release"`
	OSBuildUBR    string   `json:"os_build_ubr"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	IPAddrs       []string `json:"ip_addrs"`
	AgentVersion  string   `json:"agent_version"`
	Fingerprint   string   `json:"fingerprint"`
}

// InventoryItem matches PatchGuard central server models.InventoryItem verbatim.
type InventoryItem struct {
	ID             string         `json:"id"`
	AssetID        string         `json:"asset_id"`
	CollectorScope string         `json:"collector_scope"`
	ItemKey        string         `json:"item_key"`
	ItemType       string         `json:"item_type"`
	Ecosystem      string         `json:"ecosystem"`
	Name           string         `json:"name"`
	SourcePkg      string         `json:"source_pkg"`
	PURLBase       string         `json:"purl_base"`
	Version        string         `json:"version"`
	EVR            string         `json:"evr"`
	Arch           string         `json:"arch"`
	InstallPath    string         `json:"install_path"`
	Confidence     string         `json:"confidence"`
	SHA256         string         `json:"sha256"`
	RunningStale   bool           `json:"running_stale"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// InventoryReport matches PatchGuard central server models.InventoryReport verbatim.
type InventoryReport struct {
	AgentID        string          `json:"agent_id"`
	AssetID        string          `json:"asset_id"`
	CollectorScope string          `json:"collector_scope"`
	Seq            int64           `json:"seq"`
	BaseHash       string          `json:"base_hash"`
	ResultHash     string          `json:"result_hash"`
	Status         string          `json:"status"`
	OSInfo         AssetContext    `json:"os_info"`
	Items          []InventoryItem `json:"items"`
	DeltaMode      string          `json:"delta_mode"`
}

// AgentCommand matches PatchGuard central server models.AgentCommand verbatim.
type AgentCommand struct {
	ID        string         `json:"id"`
	AssetID   string         `json:"asset_id"`
	Type      string         `json:"type"`
	Payload   map[string]any `json:"payload,omitempty"`
	Status    string         `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
}

// State uses the exact same agent_state.json schema as Option A so operators can
// swap patchguard-agent <-> patchguard-agent-deep without re-enrolling.
type State struct {
	mu sync.Mutex `json:"-"`

	AgentID         string            `json:"agent_id"`
	AssetID         string            `json:"asset_id,omitempty"`
	AgentToken      string            `json:"agent_token,omitempty"`
	Fingerprint     string            `json:"fingerprint"`
	SeqByScope      map[string]int64  `json:"seq_by_scope"`
	LastHashByScope map[string]string `json:"last_hash_by_scope"`
}

func LoadState(path string) (*State, error) {
	st := &State{
		SeqByScope:      make(map[string]int64),
		LastHashByScope: make(map[string]string),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read state %s: %w", path, err)
		}
		st.AgentID = uuid.NewString()
		st.Fingerprint = ComputeFingerprint()
		return st, nil
	}

	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if st.AgentID == "" {
		st.AgentID = uuid.NewString()
	}
	if st.SeqByScope == nil {
		st.SeqByScope = make(map[string]int64)
	}
	if st.LastHashByScope == nil {
		st.LastHashByScope = make(map[string]string)
	}
	st.Fingerprint = ComputeFingerprint()
	return st, nil
}

func SaveState(path string, st *State) error {
	st.mu.Lock()
	data, err := json.MarshalIndent(st, "", "  ")
	st.mu.Unlock()
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp state %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename state %s: %w", path, err)
	}
	return nil
}

func (s *State) SetEnrollment(assetID, agentID, agentToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if assetID != "" {
		s.AssetID = assetID
	}
	if agentID != "" {
		s.AgentID = agentID
	}
	if agentToken != "" {
		s.AgentToken = agentToken
	}
}

func (s *State) Snapshot() (agentID, assetID, token, fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.AgentID, s.AssetID, s.AgentToken, s.Fingerprint
}

func (s *State) ScopeState(scope string) (int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SeqByScope[scope], s.LastHashByScope[scope]
}

func (s *State) CommitScope(scope string, seq int64, resultHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SeqByScope[scope] = seq
	s.LastHashByScope[scope] = resultHash
}

func ComputeFingerprint() string {
	hostname, _ := os.Hostname()
	parts := []string{
		"host:" + strings.ToLower(strings.TrimSpace(hostname)),
		"os:" + runtime.GOOS,
		"arch:" + runtime.GOARCH,
	}

	for _, idFile := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"} {
		if b, err := os.ReadFile(idFile); err == nil {
			val := strings.TrimSpace(string(b))
			if val != "" {
				parts = append(parts, "mid:"+val)
				break
			}
		}
	}

	var macs []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			mac := strings.TrimSpace(iface.HardwareAddr.String())
			if mac != "" {
				macs = append(macs, strings.ToLower(mac))
			}
		}
	}
	sort.Strings(macs)
	if len(macs) > 0 {
		parts = append(parts, "macs:"+strings.Join(macs, ","))
	}

	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func LocalIPs() []string {
	var ips []string
	seen := make(map[string]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
			continue
		}
		ipStr := ipNet.IP.String()
		if _, exists := seen[ipStr]; !exists {
			seen[ipStr] = struct{}{}
			ips = append(ips, ipStr)
		}
	}
	sort.Strings(ips)
	return ips
}

func MakeItemKey(itemType, ecosystem, name, arch, installPath string) string {
	raw := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(itemType)),
		strings.ToLower(strings.TrimSpace(ecosystem)),
		strings.ToLower(strings.TrimSpace(name)),
		strings.ToLower(strings.TrimSpace(arch)),
		strings.TrimSpace(installPath),
	}, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func ComputeSnapshotHash(items []InventoryItem) string {
	lines := make([]string, 0, len(items))
	for _, it := range items {
		lines = append(lines, strings.Join([]string{
			it.ItemKey,
			it.ItemType,
			it.Ecosystem,
			it.Name,
			it.SourcePkg,
			it.Version,
			it.EVR,
			it.Arch,
			it.PURLBase,
			it.Confidence,
			strconv.FormatBool(it.RunningStale),
		}, "|"))
	}
	sort.Strings(lines)

	h := sha256.New()
	for _, l := range lines {
		_, _ = h.Write([]byte(l))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func BuildReport(
	st *State,
	scope string,
	osInfo AssetContext,
	items []InventoryItem,
	status string,
	forceFull bool,
) (InventoryReport, bool) {
	agentID, assetID, _, _ := st.Snapshot()
	prevSeq, baseHash := st.ScopeState(scope)
	resultHash := ComputeSnapshotHash(items)

	deltaMode := "delta"
	if forceFull || baseHash == "" {
		deltaMode = "full"
	}

	changed := forceFull || baseHash == "" || resultHash != baseHash || status != "ok"
	return InventoryReport{
		AgentID:        agentID,
		AssetID:        assetID,
		CollectorScope: scope,
		Seq:            prevSeq + 1,
		BaseHash:       baseHash,
		ResultHash:     resultHash,
		Status:         status,
		OSInfo:         osInfo,
		Items:          items,
		DeltaMode:      deltaMode,
	}, changed
}

func buildPURLBase(ecosystem, name string) string {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "deb", "dpkg":
		return "pkg:deb/" + url.PathEscape(clean)
	case "rpm":
		return "pkg:rpm/" + url.PathEscape(clean)
	case "apk":
		return "pkg:apk/" + url.PathEscape(clean)
	case "npm":
		return "pkg:npm/" + url.PathEscape(clean)
	case "maven", "java-archive", "java":
		return "pkg:maven/" + clean
	case "pypi", "python":
		return "pkg:pypi/" + url.PathEscape(strings.ToLower(clean))
	case "golang", "go", "go-module":
		return "pkg:golang/" + clean
	case "nuget", "dotnet":
		return "pkg:nuget/" + url.PathEscape(clean)
	case "cargo", "rust", "rust-crate":
		return "pkg:cargo/" + url.PathEscape(clean)
	case "composer", "php":
		return "pkg:composer/" + clean
	case "gem", "ruby":
		return "pkg:gem/" + url.PathEscape(clean)
	case "pkg":
		return "pkg:freebsd/" + url.PathEscape(clean)
	case "brew":
		return "pkg:brew/" + url.PathEscape(clean)
	case "windows", "msi":
		return "pkg:generic/windows/" + url.PathEscape(strings.ToLower(clean))
	default:
		return "pkg:generic/" + url.PathEscape(strings.ToLower(clean))
	}
}

func stripPURLVersion(purl string) string {
	p := strings.TrimSpace(purl)
	if p == "" {
		return ""
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if at := strings.LastIndexByte(p, '@'); at > 0 && at > strings.LastIndexByte(p, '/') {
		p = p[:at]
	}
	return p
}
