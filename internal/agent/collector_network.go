package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

// CollectNetwork gathers host system specs, network interfaces, DNS/gateway config,
// and read-only local TLS certificate metadata under CollectorScope "network".
func CollectNetwork(ctx models.AssetContext) ([]models.InventoryItem, string) {
	now := time.Now().UTC()
	var items []models.InventoryItem
	status := "ok"

	add := func(it models.InventoryItem) {
		it.CollectorScope = "network"
		if it.Ecosystem == "" {
			it.Ecosystem = ctx.OSFamily
		}
		if it.Ecosystem == "" {
			it.Ecosystem = runtime.GOOS
		}
		if it.Arch == "" {
			it.Arch = runtime.GOARCH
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
		items = append(items, it)
	}

	// 1. System Info summary
	host := ctx.Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	sysVer := ctx.DistroRelease
	if sysVer == "" {
		sysVer = ctx.OSFamily
	}
	add(models.InventoryItem{
		ItemType:  "system_info",
		Name:      host,
		SourcePkg: host,
		Version:   sysVer,
		EVR:       ctx.OSBuildUBR,
		Metadata: map[string]any{
			"hostname":       host,
			"fqdn":           ctx.FQDN,
			"os_family":      ctx.OSFamily,
			"distro":         ctx.Distro,
			"distro_release": ctx.DistroRelease,
			"os_build_ubr":   ctx.OSBuildUBR,
			"kernel_version": ctx.KernelVersion,
			"arch":           ctx.Arch,
			"ip_addrs":       ctx.IPAddrs,
			"cpu_count":      runtime.NumCPU(),
			"agent_version":  ctx.AgentVersion,
			"fingerprint":    ctx.Fingerprint,
			"go_version":     runtime.Version(),
		},
	})

	// 2. Network Interfaces
	var localIPv4s []string
	if ifaces, err := net.Interfaces(); err != nil {
		status = "partial"
	} else {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			state := "down"
			if iface.Flags&net.FlagUp != 0 {
				state = "up"
			}
			var ipv4s, ipv6s []string
			if addrs, err := iface.Addrs(); err == nil {
				for _, addr := range addrs {
					cidr := addr.String()
					if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP != nil {
						if v4 := ipNet.IP.To4(); v4 != nil {
							ipv4s = append(ipv4s, cidr)
							if state == "up" && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
								localIPv4s = append(localIPv4s, v4.String())
							}
						} else if !ipNet.IP.IsLoopback() {
							ipv6s = append(ipv6s, cidr)
						}
					}
				}
			}
			sort.Strings(ipv4s)
			sort.Strings(ipv6s)
			add(models.InventoryItem{
				ItemType:  "network_interface",
				Name:      iface.Name,
				SourcePkg: iface.Name,
				Version:   state,
				EVR:       state,
				Metadata: map[string]any{
					"mac":   strings.ToLower(iface.HardwareAddr.String()),
					"mtu":   iface.MTU,
					"flags": iface.Flags.String(),
					"ipv4":  ipv4s,
					"ipv6":  ipv6s,
				},
			})
		}
	}

	// 3. DNS & Default Gateway
	dnsServers, searchDomains, defaultGW := collectDNSAndGateway()
	add(models.InventoryItem{
		ItemType:  "dns",
		Name:      "dns-config",
		SourcePkg: "dns-config",
		Version:   "configured",
		Metadata: map[string]any{
			"dns_servers":     dnsServers,
			"search_domains":  searchDomains,
			"default_gateway": defaultGW,
		},
	})

	// 4. Local TLS Certificate discovery (read-only)
	certs := collectLocalTLSCerts(localIPv4s)
	for _, c := range certs {
		add(c)
	}

	return items, status
}

func collectDNSAndGateway() (servers []string, search []string, gateway string) {
	if runtime.GOOS == "windows" {
		return collectWindowsDNSAndGateway()
	}
	return collectUnixDNSAndGateway()
}

func collectUnixDNSAndGateway() (servers []string, search []string, gateway string) {
	seenSrv := make(map[string]bool)
	seenSearch := make(map[string]bool)

	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "nameserver":
				ip := strings.TrimSpace(fields[1])
				if ip != "" && !seenSrv[ip] {
					seenSrv[ip] = true
					servers = append(servers, ip)
				}
			case "search", "domain":
				for _, d := range fields[1:] {
					d = strings.TrimSpace(d)
					if d != "" && !seenSearch[d] {
						seenSearch[d] = true
						search = append(search, d)
					}
				}
			}
		}
		_ = f.Close()
	}

	// Default gateway: Linux /proc/net/route first (zero shell-out), then ip/route fallback.
	if runtime.GOOS == "linux" {
		gateway = parseProcNetDefaultGW("/proc/net/route")
		if gateway == "" {
			if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
				fields := strings.Fields(string(out))
				for i := 0; i < len(fields)-1; i++ {
					if fields[i] == "via" {
						gateway = fields[i+1]
						break
					}
				}
			}
		}
	} else {
		if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if strings.HasPrefix(line, "gateway:") {
					gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
					break
				}
			}
		}
	}

	return servers, search, gateway
}

func parseProcNetDefaultGW(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		if fields[1] != "00000000" { // destination 0.0.0.0
			continue
		}
		b, err := hex.DecodeString(fields[2])
		if err != nil || len(b) != 4 {
			continue
		}
		// /proc/net/route stores IPv4 gateway in little-endian byte order.
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	return ""
}

func collectWindowsDNSAndGateway() (servers []string, search []string, gateway string) {
	seenSrv := make(map[string]bool)
	addSrv := func(s string) {
		s = strings.TrimSpace(s)
		if net.ParseIP(s) != nil && !seenSrv[s] {
			seenSrv[s] = true
			servers = append(servers, s)
		}
	}

	seenSearch := make(map[string]bool)
	addSearch := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seenSearch[s] {
			seenSearch[s] = true
			search = append(search, s)
		}
	}

	// Read-only PowerShell queries (no system mutation)
	if out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses }",
	).Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			addSrv(sc.Text())
		}
	}
	if out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-DnsClientGlobalSetting).SuffixSearchList",
	).Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			addSearch(sc.Text())
		}
	}
	if out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
	).Output(); err == nil {
		gw := strings.TrimSpace(string(out))
		if net.ParseIP(gw) != nil {
			gateway = gw
		}
	}

	// Fallback to ipconfig /all if PowerShell yielded no DNS servers.
	if len(servers) == 0 || gateway == "" {
		if out, err := exec.Command("ipconfig", "/all").Output(); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			inDNS := false
			for sc.Scan() {
				raw := sc.Text()
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" {
					inDNS = false
					continue
				}
				lower := strings.ToLower(trimmed)
				if strings.Contains(lower, "dns servers") {
					inDNS = true
					if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
						addSrv(rhs)
					}
					continue
				}
				if strings.Contains(lower, "default gateway") && gateway == "" {
					inDNS = false
					if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
						rhs = strings.TrimSpace(rhs)
						if net.ParseIP(rhs) != nil {
							gateway = rhs
						}
					}
					continue
				}
				if strings.Contains(lower, "dns suffix search list") {
					inDNS = false
					if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
						addSearch(rhs)
					}
					continue
				}
				if inDNS && !strings.Contains(trimmed, ":") {
					addSrv(trimmed)
				} else if strings.Contains(trimmed, ":") {
					inDNS = false
				}
			}
		}
	}

	return servers, search, gateway
}

func collectLocalTLSCerts(localIPv4s []string) []models.InventoryItem {
	// Candidate TLS ports: standard HTTPS/API ports + listening ports discovered by CollectServices().
	portSet := map[int]bool{
		443:  true,
		8443: true,
		9443: true,
		4443: true,
	}
	nonTLSPorts := map[int]bool{
		22: true, 25: true, 53: true, 80: true, 123: true,
		135: true, 139: true, 389: true, 445: true, 3306: true,
		3389: true, 5353: true, 5432: true, 6379: true, 27017: true,
	}

	if svcs, _ := CollectServices(); len(svcs) > 0 {
		for _, s := range svcs {
			if len(portSet) >= 32 {
				break
			}
			if raw, ok := s.Metadata["port"]; ok {
				if p := asInt(raw); p > 0 && p <= 65535 && !nonTLSPorts[p] {
					portSet[p] = true
				}
			}
		}
	}

	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	// Probe loopback + up to 4 unique non-loopback local IPv4s.
	hostSet := map[string]bool{"127.0.0.1": true}
	hosts := []string{"127.0.0.1"}
	sort.Strings(localIPv4s)
	for _, ip := range localIPv4s {
		if len(hosts) >= 5 {
			break
		}
		if ip != "" && !hostSet[ip] {
			hostSet[ip] = true
			hosts = append(hosts, ip)
		}
	}

	type target struct {
		host string
		port int
	}
	var targets []target
	for _, p := range ports {
		for _, h := range hosts {
			targets = append(targets, target{host: h, port: p})
		}
	}

	type probeRes struct {
		item models.InventoryItem
		port int
		ok   bool
	}
	results := make([]probeRes, len(targets))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			item, ok := probeTLSCert(t.host, t.port)
			results[idx] = probeRes{item: item, port: t.port, ok: ok}
		}(i, tgt)
	}
	wg.Wait()

	// Deduplicate identical cert fingerprints serving the same port across 127.0.0.1 + NIC IP.
	seen := make(map[string]bool)
	var items []models.InventoryItem
	for _, r := range results {
		if !r.ok {
			continue
		}
		dedup := fmt.Sprintf("%d|%s", r.port, r.item.SHA256)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		items = append(items, r.item)
	}
	return items
}

func probeTLSCert(host string, port int) (models.InventoryItem, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return models.InventoryItem{}, false
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // read-only local cert inspection (including self-signed certs)
		ServerName:         host,
	})
	if err := tlsConn.Handshake(); err != nil {
		return models.InventoryItem{}, false
	}
	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	if len(state.PeerCertificates) == 0 {
		return models.InventoryItem{}, false
	}
	cert := state.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])

	var sans []string
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}

	subjectCN := strings.TrimSpace(cert.Subject.CommonName)
	if subjectCN == "" {
		subjectCN = cert.Subject.String()
	}
	issuer := strings.TrimSpace(cert.Issuer.CommonName)
	if issuer == "" {
		issuer = cert.Issuer.String()
	}
	now := time.Now().UTC()
	daysRemaining := int(cert.NotAfter.Sub(now).Hours() / 24)
	expired := now.After(cert.NotAfter)
	selfSigned := cert.Subject.String() == cert.Issuer.String()

	return models.InventoryItem{
		ItemType:  "tls_cert",
		Name:      addr,
		SourcePkg: subjectCN,
		Version:   tlsVersionString(state.Version),
		SHA256:    fp,
		Metadata: map[string]any{
			"subject_cn":     subjectCN,
			"issuer":         issuer,
			"sans":           sans,
			"not_before":     cert.NotBefore.UTC().Format(time.RFC3339),
			"not_after":      cert.NotAfter.UTC().Format(time.RFC3339),
			"days_remaining": daysRemaining,
			"expired":        expired,
			"self_signed":    selfSigned,
			"port":           port,
			"key_algo":       cert.PublicKeyAlgorithm.String(),
		},
	}, true
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("TLS 0x%x", v)
	}
}

func asInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint16:
		return int(n)
	case float64:
		return int(n)
	case string:
		p, _ := strconv.Atoi(strings.TrimSpace(n))
		return p
	default:
		return 0
	}
}
