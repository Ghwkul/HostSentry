package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// State persists the agent's unique identity, enrollment token, and per-scope delta state.
type State struct {
	mu sync.Mutex `json:"-"`

	AgentID         string            `json:"agent_id"`
	AssetID         string            `json:"asset_id,omitempty"`
	AgentToken      string            `json:"agent_token,omitempty"`
	ServerURL       string            `json:"server_url,omitempty"`
	Fingerprint     string            `json:"fingerprint"`
	SeqByScope      map[string]int64  `json:"seq_by_scope"`
	LastHashByScope map[string]string `json:"last_hash_by_scope"`
}

// LoadState reads agent state from path, or initializes a new identity if absent.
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
	// Always recompute current host fingerprint for clone detection.
	st.Fingerprint = ComputeFingerprint()
	return st, nil
}

// SaveState atomically persists state to path with 0600 permissions.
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

// SetEnrollment stores the server-issued asset ID and bearer token.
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

// SetServerURL persists the central server URL used by the agent.
func (s *State) SetServerURL(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(u) != "" {
		s.ServerURL = strings.TrimSpace(u)
	}
}

// GetServerURL returns the saved central server URL, if any.
func (s *State) GetServerURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ServerURL
}

// Snapshot returns a thread-safe copy of identity fields.
func (s *State) Snapshot() (agentID, assetID, token, fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.AgentID, s.AssetID, s.AgentToken, s.Fingerprint
}

// ScopeState returns the last committed sequence and hash for a collector scope.
func (s *State) ScopeState(scope string) (int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SeqByScope[scope], s.LastHashByScope[scope]
}

// CommitScope records a successfully delivered report sequence and hash.
func (s *State) CommitScope(scope string, seq int64, resultHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SeqByScope[scope] = seq
	s.LastHashByScope[scope] = resultHash
}

// ComputeFingerprint builds a deterministic host fingerprint from hostname, OS/arch,
// machine-id/hostid (when present), and sorted non-loopback MAC addresses.
func ComputeFingerprint() string {
	hostname, _ := os.Hostname()
	var parts []string
	parts = append(parts,
		"host:"+strings.ToLower(strings.TrimSpace(hostname)),
		"os:"+runtime.GOOS,
		"arch:"+runtime.GOARCH,
	)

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

// LocalIPs returns sorted non-loopback IPv4/IPv6 addresses assigned to the host.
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
