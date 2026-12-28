package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// RunFallbackAppScan provides a zero-dependency read-only multi-ecosystem scanner
// used when the Syft binary is not installed on the endpoint.
func RunFallbackAppScan(roots []string, maxFiles, maxItems int) ([]InventoryItem, string) {
	if maxFiles <= 0 {
		maxFiles = 100000
	}
	if maxItems <= 0 {
		maxItems = 25000
	}

	now := time.Now().UTC()
	var out []InventoryItem
	seen := map[string]bool{}
	filesScanned := 0
	partial := false

	addItem := func(eco, name, ver, path, sha string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimSpace(ver)
		if name == "" || ver == "" {
			return
		}
		if len(out) >= maxItems {
			partial = true
			return
		}
		dedup := strings.ToLower(eco) + "|" + strings.ToLower(name) + "|" + ver + "|" + path
		if seen[dedup] {
			return
		}
		seen[dedup] = true
		out = append(out, InventoryItem{
			CollectorScope: "app_deps",
			ItemKey:        MakeItemKey("app_dep", eco, name, "", path),
			ItemType:       "app_dep",
			Ecosystem:      eco,
			Name:           name,
			SourcePkg:      name,
			PURLBase:       buildPURLBase(eco, name),
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "exact",
			SHA256:         sha,
			Metadata:       map[string]any{"scanner": "fallback"},
			UpdatedAt:      now,
		})
	}

	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if filesScanned >= maxFiles || len(out) >= maxItems {
				partial = true
				return filepath.SkipAll
			}
			if d.IsDir() {
				if shouldSkipFallbackDir(path, d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}

			filesScanned++
			base := strings.ToLower(d.Name())
			ext := filepath.Ext(base)

			switch {
			case base == "package-lock.json":
				for _, kv := range parsePackageLock(path) {
					addItem("npm", kv.name, kv.ver, path, "")
				}
			case base == "package.json":
				for _, kv := range parsePackageJSON(path) {
					addItem("npm", kv.name, kv.ver, path, "")
				}
			case base == "yarn.lock":
				for _, kv := range parseYarnLock(path) {
					addItem("npm", kv.name, kv.ver, path, "")
				}
			case base == "pnpm-lock.yaml":
				for _, kv := range parsePnpmLock(path) {
					addItem("npm", kv.name, kv.ver, path, "")
				}
			case base == "requirements.txt":
				for _, kv := range parseRequirementsTxt(path) {
					addItem("pypi", kv.name, kv.ver, path, "")
				}
			case base == "metadata" && strings.Contains(strings.ToLower(path), ".dist-info"):
				if n, v := parseDistInfoMetadata(path); n != "" && v != "" {
					addItem("pypi", n, v, path, "")
				}
			case base == "cargo.lock":
				for _, kv := range parseCargoLock(path) {
					addItem("cargo", kv.name, kv.ver, path, "")
				}
			case base == "poetry.lock":
				for _, kv := range parseCargoLock(path) { // same TOML [[package]] syntax
					addItem("pypi", kv.name, kv.ver, path, "")
				}
			case base == "composer.lock":
				for _, kv := range parseComposerLock(path) {
					addItem("composer", kv.name, kv.ver, path, "")
				}
			case base == "gemfile.lock":
				for _, kv := range parseGemfileLock(path) {
					addItem("gem", kv.name, kv.ver, path, "")
				}
			case strings.HasSuffix(base, ".deps.json"):
				for _, kv := range parseDotnetDepsJSON(path) {
					addItem("nuget", kv.name, kv.ver, path, "")
				}
			case ext == ".jar" || ext == ".war" || ext == ".ear":
				sha := hashFileBounded(path)
				for _, kv := range parseJavaArchive(path) {
					addItem("maven", kv.name, kv.ver, path, sha)
				}
			case ext == ".exe" || ext == "":
				if info, err := d.Info(); err == nil && info.Size() > 200*1024 && info.Size() < 100*1024*1024 {
					if bi, err := buildinfo.ReadFile(path); err == nil && bi.Main.Path != "" {
						ver := bi.Main.Version
						if ver == "" || ver == "(devel)" {
							ver = bi.GoVersion
						}
						addItem("golang", bi.Main.Path, ver, path, hashFileBounded(path))
					}
				}
			}
			return nil
		})
	}

	if partial {
		return out, "partial"
	}
	return out, "ok"
}

type nameVer struct {
	name string
	ver  string
}

func shouldSkipFallbackDir(fullPath, name string) bool {
	low := strings.ToLower(name)
	switch low {
	case ".git", "node_modules", "winsxs", "driverstore", "$recycle.bin", "system volume information", "overlay2", "containerd", "docker":
		return true
	}
	if runtime.GOOS == "windows" {
		lp := strings.ToLower(filepath.ToSlash(fullPath))
		if strings.Contains(lp, "/appdata/local/temp") {
			return true
		}
		return false
	}
	switch fullPath {
	case "/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker", "/var/lib/containerd":
		return true
	}
	return false
}

func parsePackageLock(path string) []nameVer {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 8<<20 {
		return nil
	}
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	var out []nameVer
	for k, v := range doc.Packages {
		if k == "" || v.Version == "" {
			continue
		}
		if idx := strings.LastIndex(k, "node_modules/"); idx >= 0 {
			k = k[idx+len("node_modules/"):]
		}
		out = append(out, nameVer{name: k, ver: v.Version})
	}
	return out
}

func parsePackageJSON(path string) []nameVer {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 2<<20 {
		return nil
	}
	var doc struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	if doc.Name != "" && doc.Version != "" {
		return []nameVer{{name: doc.Name, ver: doc.Version}}
	}
	return nil
}

func parseYarnLock(path string) []nameVer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nameVer
	curName := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(trim, ":") {
			spec := strings.Trim(strings.Split(trim, ",")[0], `"': `)
			if at := strings.LastIndexByte(spec, '@'); at > 0 {
				curName = spec[:at]
			}
			continue
		}
		if curName != "" && strings.HasPrefix(trim, "version ") {
			ver := strings.Trim(strings.TrimPrefix(trim, "version "), `"' `)
			if ver != "" {
				out = append(out, nameVer{name: curName, ver: ver})
			}
			curName = ""
		}
	}
	return out
}

func parsePnpmLock(path string) []nameVer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nameVer
	inPkgs := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "packages:") {
			inPkgs = true
			continue
		}
		if inPkgs && len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			inPkgs = false
		}
		if !inPkgs {
			continue
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "'/") || strings.HasPrefix(trim, "/") {
			spec := strings.Trim(strings.TrimSuffix(trim, ":"), `'/" `)
			if idx := strings.IndexByte(spec, '('); idx > 0 {
				spec = spec[:idx]
			}
			if at := strings.LastIndexByte(spec, '@'); at > 0 {
				out = append(out, nameVer{name: spec[:at], ver: spec[at+1:]})
			}
		}
	}
	return out
}

func parseRequirementsTxt(path string) []nameVer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nameVer
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if n, v, ok := strings.Cut(line, "=="); ok {
			v = strings.TrimSpace(strings.Split(v, ";")[0])
			out = append(out, nameVer{name: strings.TrimSpace(n), ver: v})
		}
	}
	return out
}

func parseDistInfoMetadata(path string) (string, string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	var name, ver string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
		if name != "" && ver != "" {
			break
		}
	}
	return name, ver
}

func parseCargoLock(path string) []nameVer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nameVer
	inPkg := false
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			out = append(out, nameVer{name: name, ver: ver})
		}
		name, ver = "", ""
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		trim := strings.TrimSpace(sc.Text())
		if trim == "[[package]]" {
			flush()
			inPkg = true
			continue
		}
		if strings.HasPrefix(trim, "[") {
			flush()
			inPkg = false
			continue
		}
		if !inPkg {
			continue
		}
		if k, v, ok := strings.Cut(trim, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if k == "name" {
				name = v
			} else if k == "version" {
				ver = v
			}
		}
	}
	flush()
	return out
}

func parseComposerLock(path string) []nameVer {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 8<<20 {
		return nil
	}
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	var out []nameVer
	for _, p := range doc.Packages {
		out = append(out, nameVer{name: p.Name, ver: strings.TrimPrefix(p.Version, "v")})
	}
	return out
}

func parseGemfileLock(path string) []nameVer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nameVer
	inSpecs := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "specs:" {
			inSpecs = true
			continue
		}
		if inSpecs && len(line) > 0 && line[0] != ' ' {
			inSpecs = false
			continue
		}
		if inSpecs && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "      ") {
			if idx := strings.IndexByte(trim, '('); idx > 0 && strings.HasSuffix(trim, ")") {
				out = append(out, nameVer{
					name: strings.TrimSpace(trim[:idx]),
					ver:  strings.TrimSpace(trim[idx+1 : len(trim)-1]),
				})
			}
		}
	}
	return out
}

func parseDotnetDepsJSON(path string) []nameVer {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4<<20 {
		return nil
	}
	var doc struct {
		Libraries map[string]any `json:"libraries"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	var out []nameVer
	for k := range doc.Libraries {
		if name, ver, ok := strings.Cut(k, "/"); ok {
			out = append(out, nameVer{name: name, ver: ver})
		}
	}
	return out
}

func parseJavaArchive(path string) []nameVer {
	info, err := os.Stat(path)
	if err != nil || info.Size() > 64<<20 {
		return nil
	}
	r, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer r.Close()

	var out []nameVer
	for _, f := range r.File {
		name := f.Name
		if strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.properties") {
			if rc, err := f.Open(); err == nil {
				if kv := parsePomProperties(rc); kv.name != "" && kv.ver != "" {
					out = append(out, kv)
				}
				rc.Close()
			}
		} else if strings.HasPrefix(name, "WEB-INF/lib/") && strings.HasSuffix(strings.ToLower(name), ".jar") && f.UncompressedSize64 <= 16<<20 {
			if rc, err := f.Open(); err == nil {
				data, err := io.ReadAll(io.LimitReader(rc, 16<<20))
				rc.Close()
				if err == nil {
					if nested, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
						for _, nf := range nested.File {
							if strings.HasPrefix(nf.Name, "META-INF/maven/") && strings.HasSuffix(nf.Name, "/pom.properties") {
								if nrc, err := nf.Open(); err == nil {
									if kv := parsePomProperties(nrc); kv.name != "" && kv.ver != "" {
										out = append(out, kv)
									}
									nrc.Close()
								}
							}
						}
					}
				}
			}
		}
	}
	return out
}

func parsePomProperties(r io.Reader) nameVer {
	var groupID, artifactID, version string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			groupID = strings.TrimSpace(v)
		case "artifactId":
			artifactID = strings.TrimSpace(v)
		case "version":
			version = strings.TrimSpace(v)
		}
	}
	if artifactID == "" || version == "" {
		return nameVer{}
	}
	name := artifactID
	if groupID != "" {
		name = groupID + "/" + artifactID
	}
	return nameVer{name: name, ver: version}
}
