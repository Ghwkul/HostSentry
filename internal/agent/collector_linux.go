//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/patchguard/patchguard/internal/models"
)

func collectOSContext() models.AssetContext {
	ctx := models.AssetContext{
		OSFamily: "linux",
		Arch:     runtime.GOARCH,
	}

	osRel := parseKeyValueFile("/etc/os-release")
	if len(osRel) == 0 {
		osRel = parseKeyValueFile("/usr/lib/os-release")
	}
	if id := osRel["ID"]; id != "" {
		ctx.Distro = strings.ToLower(id)
	}
	if ver := osRel["VERSION_ID"]; ver != "" {
		ctx.DistroRelease = ver
	} else if name := osRel["PRETTY_NAME"]; name != "" {
		ctx.DistroRelease = name
	}

	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(b))
	} else if out, err := exec.Command("uname", "-r").Output(); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(out))
	}

	return ctx
}

func collectPackages() ([]models.InventoryItem, string) {
	var all []models.InventoryItem
	foundAny := false
	hadErr := false

	// 1. Debian / Ubuntu (dpkg direct DB read)
	if items, ok, err := readDpkgStatus("/var/lib/dpkg/status"); ok {
		foundAny = true
		if err != nil {
			hadErr = true
		}
		all = append(all, items...)
	}

	// 2. Alpine Linux (apk direct DB read)
	if items, ok, err := readApkInstalled("/lib/apk/db/installed"); ok {
		foundAny = true
		if err != nil {
			hadErr = true
		}
		all = append(all, items...)
	}

	// 3. RHEL / Alma / Rocky / CentOS / Fedora / SUSE / Amazon Linux (rpm query fallback)
	if !foundAny {
		if items, ok, err := readRpmPackages(); ok {
			foundAny = true
			if err != nil {
				hadErr = true
			}
			all = append(all, items...)
		}
	}

	// 4. Snap packages (Linux desktop/server)
	if items := readSnapPackages(); len(items) > 0 {
		foundAny = true
		all = append(all, items...)
	}

	// 5. Flatpak packages
	if items := readFlatpakPackages(); len(items) > 0 {
		foundAny = true
		all = append(all, items...)
	}

	if !foundAny {
		return nil, "failed"
	}
	if hadErr {
		return all, "partial"
	}
	return all, "ok"
}

func collectHotfixes() ([]models.InventoryItem, string) {
	return []models.InventoryItem{}, "ok"
}

func readSnapPackages() []models.InventoryItem {
	var items []models.InventoryItem
	if snapPath, err := exec.LookPath("snap"); err == nil {
		if out, err := exec.Command(snapPath, "list").Output(); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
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
				items = append(items, models.InventoryItem{
					CollectorScope: "os_pkg",
					ItemType:       "os_pkg",
					Ecosystem:      "snap",
					Name:           fields[0],
					SourcePkg:      fields[0],
					Version:        fields[1],
					EVR:            fields[1],
					Arch:           runtime.GOARCH,
					InstallPath:    filepath.Join("/snap", fields[0], "current"),
					Confidence:     "exact",
					Metadata: map[string]any{
						"collector": "snap",
						"rev":       fields[2],
					},
				})
			}
			if len(items) > 0 {
				return items
			}
		}
	}

	// Direct filesystem fallback (/snap/<pkg>/<rev>)
	entries, err := os.ReadDir("/snap")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "bin" {
			continue
		}
		target, err := os.Readlink(filepath.Join("/snap", e.Name(), "current"))
		if err != nil {
			continue
		}
		rev := filepath.Base(target)
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "snap",
			Name:           e.Name(),
			SourcePkg:      e.Name(),
			Version:        rev,
			EVR:            rev,
			Arch:           runtime.GOARCH,
			InstallPath:    filepath.Join("/snap", e.Name(), rev),
			Confidence:     "inferred",
			Metadata:       map[string]any{"collector": "snap_fs"},
		})
	}
	return items
}

func readFlatpakPackages() []models.InventoryItem {
	fpPath, err := exec.LookPath("flatpak")
	if err != nil {
		return nil
	}
	out, err := exec.Command(fpPath, "list", "--columns=application,version,arch").Output()
	if err != nil {
		return nil
	}
	var items []models.InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 2 {
			continue
		}
		appID := strings.TrimSpace(fields[0])
		ver := strings.TrimSpace(fields[1])
		arch := runtime.GOARCH
		if len(fields) >= 3 && strings.TrimSpace(fields[2]) != "" {
			arch = strings.TrimSpace(fields[2])
		}
		if appID == "" || ver == "" {
			continue
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "flatpak",
			Name:           appID,
			SourcePkg:      appID,
			Version:        ver,
			EVR:            ver,
			Arch:           arch,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "flatpak"},
		})
	}
	return items
}

func readDpkgStatus(path string) ([]models.InventoryItem, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, nil
	}
	defer f.Close()

	var items []models.InventoryItem
	var cur map[string]string

	flush := func() {
		if len(cur) == 0 {
			return
		}
		if cur["Status"] != "install ok installed" {
			cur = nil
			return
		}
		name := cur["Package"]
		ver := cur["Version"]
		if name == "" || ver == "" {
			cur = nil
			return
		}
		source := cur["Source"]
		if source == "" {
			source = name
		} else if idx := strings.IndexByte(source, ' '); idx > 0 {
			source = strings.TrimSpace(source[:idx])
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "deb",
			Name:           name,
			SourcePkg:      source,
			Version:        ver,
			EVR:            ver,
			Arch:           cur["Architecture"],
			InstallPath:    path,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "dpkg",
			},
		})
		cur = nil
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // continuation line (e.g., long description)
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if cur == nil {
			cur = make(map[string]string, 6)
		}
		switch k {
		case "Package", "Status", "Version", "Architecture", "Source":
			cur[k] = strings.TrimSpace(v)
		}
	}
	flush()
	return items, true, scanner.Err()
}

func readApkInstalled(path string) ([]models.InventoryItem, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, nil
	}
	defer f.Close()

	var items []models.InventoryItem
	var name, ver, arch, origin string

	flush := func() {
		if name == "" || ver == "" {
			name, ver, arch, origin = "", "", "", ""
			return
		}
		if origin == "" {
			origin = name
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "apk",
			Name:           name,
			SourcePkg:      origin,
			Version:        ver,
			EVR:            ver,
			Arch:           arch,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "apk",
			},
		})
		name, ver, arch, origin = "", "", "", ""
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			name = val
		case 'V':
			ver = val
		case 'A':
			arch = val
		case 'o':
			origin = val
		}
	}
	flush()
	return items, true, scanner.Err()
}

func readRpmPackages() ([]models.InventoryItem, bool, error) {
	rpmPath, err := exec.LookPath("rpm")
	if err != nil {
		return nil, false, nil
	}
	cmd := exec.Command(rpmPath, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, true, err
	}

	var items []models.InventoryItem
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) < 3 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		evr := strings.TrimPrefix(strings.TrimSpace(fields[1]), "0:")
		arch := strings.TrimSpace(fields[2])
		src := name
		if len(fields) >= 4 && strings.TrimSpace(fields[3]) != "" && fields[3] != "(none)" {
			src = stripSourceRPM(strings.TrimSpace(fields[3]))
		}
		if name == "" || evr == "" {
			continue
		}
		items = append(items, models.InventoryItem{
			CollectorScope: "os_pkg",
			ItemType:       "os_pkg",
			Ecosystem:      "rpm",
			Name:           name,
			SourcePkg:      src,
			Version:        evr,
			EVR:            evr,
			Arch:           arch,
			InstallPath:    "/var/lib/rpm",
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "rpm",
			},
		})
	}
	return items, true, scanner.Err()
}

// stripSourceRPM turns "openssl-3.0.7-27.el9_2.src.rpm" into "openssl".
func stripSourceRPM(srpm string) string {
	s := strings.TrimSuffix(srpm, ".src.rpm")
	// Strip release and version segments (last two '-')
	if idx := strings.LastIndexByte(s, '-'); idx > 0 {
		s = s[:idx]
		if idx2 := strings.LastIndexByte(s, '-'); idx2 > 0 {
			s = s[:idx2]
		}
	}
	if s == "" {
		return srpm
	}
	return s
}

func collectServices() ([]models.InventoryItem, string) {
	inodes := make(map[string]int) // socket inode -> port
	readProcNet := func(path string) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			if fields[3] != "0A" { // TCP_LISTEN
				continue
			}
			_, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			pBytes, err := hex.DecodeString(portHex)
			if err != nil || len(pBytes) != 2 {
				continue
			}
			port := int(pBytes[0])<<8 | int(pBytes[1])
			inode := fields[9]
			if inode != "0" {
				inodes[inode] = port
			}
		}
	}

	readProcNet("/proc/net/tcp")
	readProcNet("/proc/net/tcp6")

	if len(inodes) == 0 {
		return []models.InventoryItem{}, "ok"
	}

	inodeProc := make(map[string]procInfo)
	entries, err := os.ReadDir("/proc")
	status := "ok"
	if err != nil {
		status = "partial"
	} else {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			fdDir := filepath.Join("/proc", e.Name(), "fd")
			fds, err := os.ReadDir(fdDir)
			if err != nil {
				continue
			}
			for _, fd := range fds {
				link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
				if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
					continue
				}
				ino := link[len("socket:[") : len(link)-1]
				if _, wanted := inodes[ino]; !wanted {
					continue
				}
				exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
				stale := strings.HasSuffix(exe, " (deleted)")
				cleanExe := strings.TrimSuffix(exe, " (deleted)")
				comm := ""
				if b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(b))
				}
				inodeProc[ino] = procInfo{pid: pid, comm: comm, exe: cleanExe, stale: stale}
			}
		}
	}

	seen := make(map[string]bool)
	var items []models.InventoryItem
	for ino, port := range inodes {
		pi := inodeProc[ino]
		name := pi.comm
		if name == "" {
			name = fmt.Sprintf("tcp-%d", port)
		}
		key := fmt.Sprintf("%s:%d", name, port)
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "services",
			ItemType:       "service",
			Ecosystem:      "linux",
			Name:           name,
			Version:        "listening",
			InstallPath:    pi.exe,
			RunningStale:   pi.stale,
			Confidence:     "exact",
			Metadata: map[string]any{
				"port": port,
				"pid":  pi.pid,
			},
		})
	}
	return items, status
}

type procInfo struct {
	pid   int
	comm  string
	exe   string
	stale bool
}

func collectProcesses() ([]models.InventoryItem, string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, "partial"
	}
	var items []models.InventoryItem
	seen := make(map[string]bool)
	for _, e := range entries {
		if !e.IsDir() || len(items) >= 400 {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		procDir := filepath.Join("/proc", e.Name())
		commBytes, err := os.ReadFile(filepath.Join(procDir, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		if comm == "" {
			continue
		}
		exe, _ := os.Readlink(filepath.Join(procDir, "exe"))
		stale := strings.HasSuffix(exe, " (deleted)")
		cleanExe := strings.TrimSuffix(exe, " (deleted)")
		cmdline := ""
		if cb, err := os.ReadFile(filepath.Join(procDir, "cmdline")); err == nil {
			cmdline = strings.TrimSpace(strings.ReplaceAll(string(cb), "\x00", " "))
			if len(cmdline) > 240 {
				cmdline = cmdline[:240]
			}
		}
		dedup := strings.ToLower(comm + "|" + cleanExe)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		items = append(items, models.InventoryItem{
			CollectorScope: "processes",
			ItemType:       "process",
			Ecosystem:      "linux",
			Name:           comm,
			Version:        "running",
			InstallPath:    cleanExe,
			RunningStale:   stale,
			Confidence:     "exact",
			Metadata: map[string]any{
				"pid":     pid,
				"cmdline": cmdline,
				"state":   "running",
			},
		})
	}
	return items, "ok"
}
