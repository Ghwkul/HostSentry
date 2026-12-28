package cve

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/patchguard/patchguard/internal/models"
)

var advisoryNamespace = uuid.MustParse("8e5b1c2d-9f4a-4c3b-8a7e-1d2f3a4b5c6d")

func deterministicUUID(parts ...string) string {
	key := ""
	for i, p := range parts {
		if i > 0 {
			key += "|"
		}
		key += p
	}
	return uuid.NewSHA1(advisoryNamespace, []byte(key)).String()
}

// SeedBuiltInAdvisories returns a curated set of realistic advisories spanning
// Ubuntu/Debian (dpkg backports), RHEL/Alma (rpm), Alpine (apk), npm/JS (semver),
// Windows Server/IIS, macOS, and upstream entries so demos detect real issues
// out of the box—even when offline or air-gapped.
func SeedBuiltInAdvisories() []models.Advisory {
	now := time.Now().UTC()
	ts := func(y int, m time.Month, d int) time.Time {
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}

	raw := []models.Advisory{
		// --- Ubuntu 22.04 / 24.04 (dpkg backports) ---
		{
			VulnID: "CVE-2024-6387", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "openssh-server", SourcePkg: "openssh", PURLBase: "pkg:deb/ubuntu/openssh-server",
			VersionScheme: "dpkg", FixedVersion: "1:8.9p1-3ubuntu0.10",
			CVSSScore: 8.1, EPSSScore: 0.72, IsKEV: true, Severity: "critical",
			Summary:     "regreSSHion: unauthenticated signal-handler race condition enabling remote root code execution in OpenSSH.",
			PublishedAt: ts(2024, 7, 1), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-6387", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "24.04",
			PackageName: "openssh-server", SourcePkg: "openssh", PURLBase: "pkg:deb/ubuntu/openssh-server",
			VersionScheme: "dpkg", FixedVersion: "1:9.6p1-3ubuntu13.3",
			CVSSScore: 8.1, EPSSScore: 0.72, IsKEV: true, Severity: "critical",
			Summary:     "regreSSHion: unauthenticated signal-handler race condition enabling remote root code execution in OpenSSH.",
			PublishedAt: ts(2024, 7, 1), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-44487", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "nginx", SourcePkg: "nginx", PURLBase: "pkg:deb/ubuntu/nginx",
			VersionScheme: "dpkg", FixedVersion: "1.18.0-6ubuntu14.4",
			CVSSScore: 7.5, EPSSScore: 0.94, IsKEV: true, Severity: "critical",
			Summary:     "HTTP/2 Rapid Reset attack allows denial of service via stream cancellation floods (Ubuntu backport).",
			PublishedAt: ts(2023, 10, 10), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-5678", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "openssl", SourcePkg: "openssl", PURLBase: "pkg:deb/ubuntu/openssl",
			VersionScheme: "dpkg", FixedVersion: "3.0.2-0ubuntu1.14",
			CVSSScore: 5.3, EPSSScore: 0.04, IsKEV: false, Severity: "medium",
			Summary:     "Excessive time spent checking excessively long DH keys in OpenSSL.",
			PublishedAt: ts(2023, 11, 6), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-38545", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "curl", SourcePkg: "curl", PURLBase: "pkg:deb/ubuntu/curl",
			VersionScheme: "dpkg", FixedVersion: "7.81.0-1ubuntu1.14",
			CVSSScore: 9.8, EPSSScore: 0.89, IsKEV: true, Severity: "critical",
			Summary:     "SOCKS5 heap buffer overflow in curl/libcurl enabling potential remote code execution.",
			PublishedAt: ts(2023, 10, 11), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-22809", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "sudo", SourcePkg: "sudo", PURLBase: "pkg:deb/ubuntu/sudo",
			VersionScheme: "dpkg", FixedVersion: "1.9.9-1ubuntu2.3",
			CVSSScore: 7.8, EPSSScore: 0.12, IsKEV: false, Severity: "high",
			Summary:     "Privilege escalation via arbitrary file editing in sudoedit when extra arguments are passed.",
			PublishedAt: ts(2023, 1, 18), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-4911", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "libc6", SourcePkg: "glibc", PURLBase: "pkg:deb/ubuntu/libc6",
			VersionScheme: "dpkg", FixedVersion: "2.35-0ubuntu3.4",
			CVSSScore: 7.8, EPSSScore: 0.61, IsKEV: false, Severity: "high",
			Summary:     "Looney Tunables: buffer overflow in glibc ld.so GLIBC_TUNABLES handling enables local root escalation.",
			PublishedAt: ts(2023, 10, 3), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-0450", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "python3", SourcePkg: "python3.10", PURLBase: "pkg:deb/ubuntu/python3",
			VersionScheme: "dpkg", FixedVersion: "3.10.12-1~22.04.4",
			CVSSScore: 6.2, EPSSScore: 0.02, IsKEV: false, Severity: "medium",
			Summary:     "CPython zipfile module susceptible to quoted-overlap zip-bomb resource exhaustion.",
			PublishedAt: ts(2024, 3, 20), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-45853", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "22.04",
			PackageName: "zlib1g", SourcePkg: "zlib", PURLBase: "pkg:deb/ubuntu/zlib1g",
			VersionScheme: "dpkg", FixedVersion: "1:1.2.11.dfsg-2ubuntu9.2",
			CVSSScore: 9.8, EPSSScore: 0.08, IsKEV: false, Severity: "high",
			Summary:     "Integer overflow and heap buffer overflow in zlib MiniZip contrib utility.",
			PublishedAt: ts(2023, 10, 14), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-6119", Source: "ubuntu-usn", Ecosystem: "deb", Distro: "ubuntu", DistroRelease: "24.04",
			PackageName: "openssl", SourcePkg: "openssl", PURLBase: "pkg:deb/ubuntu/openssl",
			VersionScheme: "dpkg", FixedVersion: "3.0.13-0ubuntu3.4",
			CVSSScore: 7.5, EPSSScore: 0.06, IsKEV: false, Severity: "high",
			Summary:     "Possible denial of service when checking X.509 name constraints in OpenSSL.",
			PublishedAt: ts(2024, 9, 3), ModifiedAt: now, Status: "active",
		},

		// --- RHEL / Alma / Rocky 9 (rpm backports) ---
		{
			VulnID: "CVE-2024-6119", Source: "redhat-csaf", Ecosystem: "rpm", Distro: "rhel", DistroRelease: "9",
			PackageName: "openssl", SourcePkg: "openssl", PURLBase: "pkg:rpm/redhat/openssl",
			VersionScheme: "rpm", FixedVersion: "1:3.0.7-28.el9_4",
			CVSSScore: 7.5, EPSSScore: 0.06, IsKEV: false, Severity: "high",
			Summary:     "Possible denial of service checking X.509 name constraints in OpenSSL (RHEL/Alma/Rocky 9).",
			PublishedAt: ts(2024, 9, 3), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-38476", Source: "redhat-csaf", Ecosystem: "rpm", Distro: "rhel", DistroRelease: "9",
			PackageName: "httpd", SourcePkg: "httpd", PURLBase: "pkg:rpm/redhat/httpd",
			VersionScheme: "rpm", FixedVersion: "2.4.57-11.el9_4.1",
			CVSSScore: 9.8, EPSSScore: 0.45, IsKEV: false, Severity: "critical",
			Summary:     "Apache HTTP Server backend response handler confusion leading to SSRF and info disclosure.",
			PublishedAt: ts(2024, 7, 1), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-6387", Source: "redhat-csaf", Ecosystem: "rpm", Distro: "rhel", DistroRelease: "9",
			PackageName: "openssh", SourcePkg: "openssh", PURLBase: "pkg:rpm/redhat/openssh",
			VersionScheme: "rpm", FixedVersion: "8.7p1-38.el9_4.1",
			CVSSScore: 8.1, EPSSScore: 0.72, IsKEV: true, Severity: "critical",
			Summary:     "regreSSHion OpenSSH signal-handler race condition (RHEL/Alma/Rocky 9).",
			PublishedAt: ts(2024, 7, 1), ModifiedAt: now, Status: "active",
		},

		// --- Alpine Linux (apk) ---
		{
			VulnID: "CVE-2024-58251", Source: "alpine-secdb", Ecosystem: "apk", Distro: "alpine", DistroRelease: "3.20",
			PackageName: "busybox", SourcePkg: "busybox", PURLBase: "pkg:apk/alpine/busybox",
			VersionScheme: "apk", FixedVersion: "1.36.1-r32",
			CVSSScore: 6.5, EPSSScore: 0.05, IsKEV: false, Severity: "medium",
			Summary:     "Command/escape handling flaw in BusyBox netstat/shell utilities on Alpine 3.20.",
			PublishedAt: ts(2025, 4, 24), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-13176", Source: "alpine-secdb", Ecosystem: "apk", Distro: "alpine", DistroRelease: "3.20",
			PackageName: "openssl", SourcePkg: "openssl", PURLBase: "pkg:apk/alpine/openssl",
			VersionScheme: "apk", FixedVersion: "3.3.3-r0",
			CVSSScore: 5.9, EPSSScore: 0.03, IsKEV: false, Severity: "medium",
			Summary:     "Timing side-channel in ECDSA signature computation in OpenSSL on Alpine 3.20.",
			PublishedAt: ts(2025, 1, 20), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2025-0725", Source: "alpine-secdb", Ecosystem: "apk", Distro: "alpine", DistroRelease: "3.20",
			PackageName: "curl", SourcePkg: "curl", PURLBase: "pkg:apk/alpine/curl",
			VersionScheme: "apk", FixedVersion: "8.12.1-r1",
			CVSSScore: 7.5, EPSSScore: 0.14, IsKEV: false, Severity: "high",
			Summary:     "Buffer overflow during automatic gzip decompression with legacy zlib in libcurl.",
			PublishedAt: ts(2025, 2, 13), ModifiedAt: now, Status: "active",
		},

		// --- Java / Maven (Log4Shell & Log4j family) ---
		{
			VulnID: "CVE-2021-44228", Source: "osv-maven", Ecosystem: "maven",
			PackageName: "log4j-core", SourcePkg: "org.apache.logging.log4j:log4j-core", PURLBase: "pkg:maven/org.apache.logging.log4j/log4j-core",
			VersionScheme: "semver", AffectedRange: ">=2.0-beta9 <2.17.1", FixedVersion: "2.17.1",
			CVSSScore: 10.0, EPSSScore: 0.97, IsKEV: true, Severity: "critical",
			Summary:     "Log4Shell: Unauthenticated remote code execution via JNDI lookup injection in Apache Log4j2 core.",
			PublishedAt: ts(2021, 12, 10), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2021-45046", Source: "osv-maven", Ecosystem: "maven",
			PackageName: "log4j-core", SourcePkg: "org.apache.logging.log4j:log4j-core", PURLBase: "pkg:maven/org.apache.logging.log4j/log4j-core",
			VersionScheme: "semver", AffectedRange: ">=2.0-beta9 <2.16.0", FixedVersion: "2.16.0",
			CVSSScore: 9.0, EPSSScore: 0.94, IsKEV: true, Severity: "critical",
			Summary:     "Apache Log4j2 incomplete fix for Log4Shell enabling RCE via crafted MDC/Thread Context patterns.",
			PublishedAt: ts(2021, 12, 14), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2021-45105", Source: "osv-maven", Ecosystem: "maven",
			PackageName: "log4j-core", SourcePkg: "org.apache.logging.log4j:log4j-core", PURLBase: "pkg:maven/org.apache.logging.log4j/log4j-core",
			VersionScheme: "semver", AffectedRange: ">=2.0-beta9 <2.17.0", FixedVersion: "2.17.0",
			CVSSScore: 5.9, EPSSScore: 0.45, IsKEV: false, Severity: "medium",
			Summary:     "Uncontrolled recursion in Apache Log4j2 leading to denial of service via self-referential lookups.",
			PublishedAt: ts(2021, 12, 18), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2021-44832", Source: "osv-maven", Ecosystem: "maven",
			PackageName: "log4j-api", SourcePkg: "org.apache.logging.log4j:log4j-api", PURLBase: "pkg:maven/org.apache.logging.log4j/log4j-api",
			VersionScheme: "semver", AffectedRange: ">=2.0-beta7 <2.17.1", FixedVersion: "2.17.1",
			CVSSScore: 6.6, EPSSScore: 0.30, IsKEV: false, Severity: "high",
			Summary:     "Apache Log4j2 JDBC Appender arbitrary code execution risk when attacker controls config (upgrade alongside log4j-core).",
			PublishedAt: ts(2021, 12, 28), ModifiedAt: now, Status: "active",
		},

		// --- npm / JavaScript (semver) ---
		{
			VulnID: "CVE-2025-13465", Source: "osv-npm", Ecosystem: "npm",
			PackageName: "lodash", SourcePkg: "lodash", PURLBase: "pkg:npm/lodash",
			VersionScheme: "semver", AffectedRange: "<=4.17.21", FixedVersion: "4.17.22",
			CVSSScore: 8.8, EPSSScore: 0.34, IsKEV: false, Severity: "high",
			Summary:     "Prototype pollution in lodash _.unset/_.omit utilities allowing property injection.",
			PublishedAt: ts(2025, 11, 15), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2025-29927", Source: "osv-npm", Ecosystem: "npm",
			PackageName: "next", SourcePkg: "next", PURLBase: "pkg:npm/next",
			VersionScheme: "semver", AffectedRange: ">=14.0.0 <14.2.25 || >=15.0.0 <15.2.3", FixedVersion: "15.2.3",
			CVSSScore: 9.1, EPSSScore: 0.88, IsKEV: true, Severity: "critical",
			Summary:     "Next.js middleware authorization bypass via x-middleware-subrequest header.",
			PublishedAt: ts(2025, 3, 21), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2022-31129", Source: "osv-npm", Ecosystem: "npm",
			PackageName: "moment", SourcePkg: "moment", PURLBase: "pkg:npm/moment",
			VersionScheme: "semver", AffectedRange: ">=2.18.0 <2.29.4", FixedVersion: "2.29.4",
			CVSSScore: 7.5, EPSSScore: 0.09, IsKEV: false, Severity: "high",
			Summary:     "Inefficient regular expression complexity (ReDoS) in moment.js string-to-date parsing.",
			PublishedAt: ts(2022, 7, 6), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2026-88057", Source: "osv-npm", Ecosystem: "npm",
			PackageName: "@angular/core", SourcePkg: "@angular/core", PURLBase: "pkg:npm/%40angular/core",
			VersionScheme: "semver", AffectedRange: "<21.2.20", FixedVersion: "21.2.20",
			CVSSScore: 7.4, EPSSScore: 0.16, IsKEV: false, Severity: "high",
			Summary:     "Angular directive host binding sanitization bypass leading to cross-site scripting (XSS).",
			PublishedAt: ts(2026, 8, 12), ModifiedAt: now, Status: "active",
		},

		// --- Windows Server / IIS (build.UBR) ---
		{
			VulnID: "CVE-2024-38077", Source: "msrc-csaf", Ecosystem: "windows", Distro: "windows", DistroRelease: "2022",
			PackageName: "windows-server", SourcePkg: "windows-server", PURLBase: "pkg:windows/windows-server",
			VersionScheme: "generic", FixedVersion: "10.0.20348.2582",
			CVSSScore: 9.8, EPSSScore: 0.85, IsKEV: true, Severity: "critical",
			Summary:     "MadLicense: Windows Remote Desktop Licensing Service unauthenticated remote code execution.",
			PublishedAt: ts(2024, 7, 9), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2023-44487", Source: "msrc-csaf", Ecosystem: "windows", Distro: "windows", DistroRelease: "2022",
			PackageName: "microsoft-iis", SourcePkg: "http.sys", PURLBase: "pkg:windows/microsoft-iis",
			VersionScheme: "generic", FixedVersion: "10.0.20348.2031",
			CVSSScore: 7.5, EPSSScore: 0.94, IsKEV: true, Severity: "critical",
			Summary:     "HTTP/2 Rapid Reset denial of service vulnerability affecting IIS / HTTP.sys.",
			PublishedAt: ts(2023, 10, 10), ModifiedAt: now, Status: "active",
		},

		// --- macOS ---
		{
			VulnID: "CVE-2024-23222", Source: "apple-advisory", Ecosystem: "macos", Distro: "macos",
			PackageName: "macos", SourcePkg: "webkit", PURLBase: "pkg:macos/macos",
			VersionScheme: "generic", FixedVersion: "14.3",
			CVSSScore: 8.8, EPSSScore: 0.77, IsKEV: true, Severity: "critical",
			Summary:     "WebKit type confusion vulnerability allowing arbitrary code execution on macOS.",
			PublishedAt: ts(2024, 1, 22), ModifiedAt: now, Status: "active",
		},

		// --- Upstream NVD entries (intentionally shadowed by distro backports!) ---
		{
			VulnID: "CVE-2021-23017", Source: "nvd", Ecosystem: "generic",
			PackageName: "nginx", SourcePkg: "nginx",
			VersionScheme: "semver", FixedVersion: "1.20.1",
			CVSSScore: 7.7, EPSSScore: 0.28, IsKEV: false, Severity: "high",
			Summary:     "Upstream nginx DNS resolver off-by-one heap write (must NOT false-positive on patched Ubuntu backports).",
			PublishedAt: ts(2021, 5, 25), ModifiedAt: now, Status: "active",
		},
		{
			VulnID: "CVE-2024-5535", Source: "nvd", Ecosystem: "generic",
			PackageName: "openssl", SourcePkg: "openssl",
			VersionScheme: "semver", FixedVersion: "3.0.15",
			CVSSScore: 9.1, EPSSScore: 0.05, IsKEV: false, Severity: "high",
			Summary:     "Upstream OpenSSL SSL_select_next_proto buffer overread (distro backport feeds take precedence).",
			PublishedAt: ts(2024, 6, 27), ModifiedAt: now, Status: "active",
		},
	}

	out := make([]models.Advisory, len(raw))
	for i, adv := range raw {
		adv.ID = deterministicUUID(
			"adv",
			adv.VulnID,
			adv.Source,
			adv.Distro,
			adv.DistroRelease,
			adv.PackageName,
		)
		if adv.Status == "" {
			adv.Status = "active"
		}
		if adv.PURLBase == "" {
			adv.PURLBase = fmt.Sprintf("pkg:%s/%s", adv.Ecosystem, adv.PackageName)
		}
		out[i] = adv
	}
	return out
}
