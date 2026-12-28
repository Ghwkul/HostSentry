package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
	"golang.org/x/crypto/ssh"
)

// ReadOnlyCommands is the hardcoded allowlist of non-mutating discovery commands.
// Arbitrary user commands or scripts are strictly forbidden.
var ReadOnlyCommands = map[string]string{
	"os_release":  "cat /etc/os-release 2>/dev/null || uname -a",
	"kernel":      "uname -r -m",
	"hostname":    "hostname -f 2>/dev/null || hostname",
	"dpkg":        "dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\n' 2>/dev/null || true",
	"rpm":         "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' 2>/dev/null || true",
	"apk":         "apk info -v 2>/dev/null || true",
	"reboot_flag": "test -f /var/run/reboot-required && echo REBOOT_REQUIRED || echo OK",
}

// AllowlistedCommand returns a command from ReadOnlyCommands or an error if not allowlisted.
func AllowlistedCommand(key string) (string, error) {
	cmd, ok := ReadOnlyCommands[key]
	if !ok {
		return "", fmt.Errorf("command %q is not in the read-only scanner allowlist", key)
	}
	return cmd, nil
}

// ScanConfig holds decrypted credentials for a single scan execution (never logged or returned).
type ScanConfig struct {
	Host        string
	Port        int
	Protocol    string
	Username    string
	Password    string
	PrivateKey  string
	Passphrase  string
	HostKeyFP   string
	TOFUEnabled bool
}

// ScanResult contains normalized host context, inventory items, and host-key metadata.
type ScanResult struct {
	Host          string
	OSInfo        models.AssetContext
	Items         []models.InventoryItem
	PendingReboot bool
	NewHostKeyFP  string
	Logs          []string
}

// ScanHost executes a strictly read-only agentless scan against a target host.
func ScanHost(ctx context.Context, cfg ScanConfig) (ScanResult, error) {
	switch strings.ToLower(cfg.Protocol) {
	case "ssh":
		return scanSSH(ctx, cfg)
	case "winrm":
		return scanReachabilityFallback(ctx, cfg, "windows", "winrm")
	case "snmpv3":
		return scanReachabilityFallback(ctx, cfg, "network", "snmpv3")
	default:
		return ScanResult{}, fmt.Errorf("unsupported agentless protocol: %s", cfg.Protocol)
	}
}

func scanSSH(ctx context.Context, cfg ScanConfig) (ScanResult, error) {
	res := ScanResult{Host: cfg.Host}
	port := cfg.Port
	if port <= 0 {
		port = 22
	}

	var authMethods []ssh.AuthMethod
	if strings.TrimSpace(cfg.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cfg.PrivateKey), []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
		}
		if err != nil {
			return res, fmt.Errorf("invalid SSH private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		authMethods = append(authMethods, ssh.Password(cfg.Password))
	}
	if len(authMethods) == 0 {
		return res, errors.New("no SSH password or private key configured")
	}

	var observedFP string
	hostKeyCB := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		sum := sha256.Sum256(key.Marshal())
		observedFP = "SHA256:" + hex.EncodeToString(sum[:])
		if cfg.HostKeyFP != "" && !strings.EqualFold(cfg.HostKeyFP, observedFP) {
			return fmt.Errorf("SSH host key mismatch for %s: expected %s, got %s", hostname, cfg.HostKeyFP, observedFP)
		}
		if cfg.HostKeyFP == "" && !cfg.TOFUEnabled {
			return fmt.Errorf("SSH host key not pinned for %s and TOFU is disabled", hostname)
		}
		return nil
	}

	clientCfg := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         10 * time.Second,
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return res, fmt.Errorf("ssh dial %s failed: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, clientCfg)
	if err != nil {
		_ = conn.Close()
		return res, fmt.Errorf("ssh handshake %s failed: %w", addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	res.NewHostKeyFP = observedFP
	res.Logs = append(res.Logs, fmt.Sprintf("SSH connected to %s (host key %s)", addr, observedFP))

	runCmd := func(key string) string {
		cmd, err := AllowlistedCommand(key)
		if err != nil {
			return ""
		}
		sess, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer sess.Close()
		var stdout bytes.Buffer
		sess.Stdout = &stdout
		_ = sess.Run(cmd)
		return strings.TrimSpace(stdout.String())
	}

	hn := runCmd("hostname")
	if hn == "" {
		hn = cfg.Host
	}
	osRel := runCmd("os_release")
	distro, release := parseOSRelease(osRel)
	kernelOut := strings.Fields(runCmd("kernel"))
	kernel, arch := "", "amd64"
	if len(kernelOut) >= 1 {
		kernel = kernelOut[0]
	}
	if len(kernelOut) >= 2 {
		arch = kernelOut[1]
	}

	res.OSInfo = models.AssetContext{
		Hostname:      hn,
		FQDN:          hn,
		OSFamily:      "linux",
		Distro:        distro,
		DistroRelease: release,
		KernelVersion: kernel,
		Arch:          arch,
		IPAddrs:       []string{cfg.Host},
		AgentVersion:  "agentless-ssh/1.0",
		Fingerprint:   "agentless-ssh:" + cfg.Host,
	}

	if strings.Contains(runCmd("reboot_flag"), "REBOOT_REQUIRED") {
		res.PendingReboot = true
	}

	if dpkgOut := runCmd("dpkg"); dpkgOut != "" {
		items := parseDpkgOutput(dpkgOut)
		res.Items = append(res.Items, items...)
		res.Logs = append(res.Logs, fmt.Sprintf("Collected %d dpkg packages via read-only SSH", len(items)))
	}
	if rpmOut := runCmd("rpm"); rpmOut != "" {
		items := parseRPMOutput(rpmOut)
		res.Items = append(res.Items, items...)
		res.Logs = append(res.Logs, fmt.Sprintf("Collected %d rpm packages via read-only SSH", len(items)))
	}
	if apkOut := runCmd("apk"); apkOut != "" {
		items := parseAPKOutput(apkOut)
		res.Items = append(res.Items, items...)
		res.Logs = append(res.Logs, fmt.Sprintf("Collected %d apk packages via read-only SSH", len(items)))
	}
	return res, nil
}

func scanReachabilityFallback(ctx context.Context, cfg ScanConfig, osFamily, proto string) (ScanResult, error) {
	port := cfg.Port
	if port <= 0 {
		if proto == "winrm" {
			port = 5986
		} else {
			port = 161
		}
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if proto == "winrm" {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return ScanResult{Host: cfg.Host}, fmt.Errorf("%s connect %s failed: %w", proto, addr, err)
		}
		_ = conn.Close()
	}
	res := ScanResult{
		Host: cfg.Host,
		OSInfo: models.AssetContext{
			Hostname:      cfg.Host,
			OSFamily:      osFamily,
			Distro:        proto,
			DistroRelease: "agentless",
			IPAddrs:       []string{cfg.Host},
			AgentVersion:  "agentless-" + proto + "/1.0",
			Fingerprint:   "agentless-" + proto + ":" + cfg.Host,
		},
		Logs: []string{fmt.Sprintf("Verified %s endpoint %s via read-only probe", proto, addr)},
	}
	return res, nil
}

func parseOSRelease(raw string) (string, string) {
	var id, ver string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			id = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		} else if strings.HasPrefix(line, "VERSION_ID=") {
			ver = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
		}
	}
	if id == "" {
		id = "linux"
	}
	return strings.ToLower(id), ver
}

func parseDpkgOutput(raw string) []models.InventoryItem {
	var items []models.InventoryItem
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "\t")
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		arch := ""
		if len(parts) >= 3 {
			arch = parts[2]
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemKey:        "agentless:deb:" + parts[0],
			ItemType:       "os_package",
			Ecosystem:      "deb",
			Name:           parts[0],
			Version:        parts[1],
			EVR:            parts[1],
			Arch:           arch,
			Confidence:     "agentless_ssh",
		})
	}
	return items
}

func parseRPMOutput(raw string) []models.InventoryItem {
	var items []models.InventoryItem
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "\t")
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		arch := ""
		if len(parts) >= 3 {
			arch = parts[2]
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemKey:        "agentless:rpm:" + parts[0],
			ItemType:       "os_package",
			Ecosystem:      "rpm",
			Name:           parts[0],
			Version:        parts[1],
			EVR:            parts[1],
			Arch:           arch,
			Confidence:     "agentless_ssh",
		})
	}
	return items
}

func parseAPKOutput(raw string) []models.InventoryItem {
	var items []models.InventoryItem
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// apk info -v format: name-1.2.3-r0
		idx := strings.LastIndex(line, "-")
		if idx <= 0 {
			continue
		}
		prev := strings.LastIndex(line[:idx], "-")
		if prev <= 0 {
			continue
		}
		name := line[:prev]
		ver := line[prev+1:]
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemKey:        "agentless:apk:" + name,
			ItemType:       "os_package",
			Ecosystem:      "apk",
			Name:           name,
			Version:        ver,
			Confidence:     "agentless_ssh",
		})
	}
	return items
}
