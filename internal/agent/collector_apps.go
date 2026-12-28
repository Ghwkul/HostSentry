package agent

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/patchguard/patchguard/internal/models"
)

const (
	defaultMaxAppFiles = 100000
	defaultMaxAppItems = 25000
	maxSHA256Bytes     = 16 * 1024 * 1024
	maxArchiveBytes    = 128 * 1024 * 1024
	maxNestedJarBytes  = 32 * 1024 * 1024
	maxNestedJars      = 200
	maxGoBinaryBytes   = 128 * 1024 * 1024
	minGoBinaryBytes   = 256 * 1024
)

var (
	jarVersionRe   = regexp.MustCompile(`^([A-Za-z0-9._-]+?)-([0-9][A-Za-z0-9._-]*)\.(?:jar|war|ear)$`)
	gradleCoordRe  = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.+-]*)["']`)
	gradleMapDepRe = regexp.MustCompile(`group\s*[:=]\s*["']([^"']+)["'].*?name\s*[:=]\s*["']([^"']+)["'].*?version\s*[:=]\s*["']([0-9][^"']*)["']`)
)

// AppScanOptions controls whole-drive vs targeted deep application dependency scanning.
type AppScanOptions struct {
	CustomPaths []string
	DeepScan    bool
	MaxFiles    int
	MaxItems    int
}

// CollectAppDeps scans configured or default application directories (preserving backward compatibility).
func CollectAppDeps(customPaths []string) ([]models.InventoryItem, string) {
	return CollectAppDepsWithOptions(AppScanOptions{
		CustomPaths: customPaths,
		DeepScan:    false,
		MaxFiles:    defaultMaxAppFiles,
		MaxItems:    defaultMaxAppItems,
	})
}

// CollectAppDepsWithOptions scans local drives or explicit paths strictly read-only for:
// Java (.jar/.war/.ear incl. 1-level nested libs, pom.xml, build.gradle/.kts),
// Node (package-lock.json, package.json, yarn.lock, pnpm-lock.yaml),
// Python (requirements.txt, *.dist-info/METADATA, poetry.lock),
// Go compiled binaries (debug/buildinfo), .NET/NuGet (*.deps.json),
// Rust (Cargo.lock), PHP (composer.lock), and Ruby (Gemfile.lock).
func CollectAppDepsWithOptions(opts AppScanOptions) ([]models.InventoryItem, string) {
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = defaultMaxAppFiles
	}
	if opts.MaxItems <= 0 {
		opts.MaxItems = defaultMaxAppItems
	}

	roots := resolveAppScanRoots(opts)
	if len(roots) == 0 {
		return nil, "ok"
	}

	now := time.Now().UTC()
	var items []models.InventoryItem
	seen := make(map[string]bool, 1024)
	shaCache := make(map[string]string, 256)
	filesScanned := 0
	hitLimit := false

	getSHA := func(path string) string {
		if path == "" {
			return ""
		}
		if h, ok := shaCache[path]; ok {
			return h
		}
		h := sha256FileSmall(path)
		shaCache[path] = h
		return h
	}

	addItem := func(it models.InventoryItem) {
		if it.Name == "" || it.Version == "" {
			return
		}
		if len(items) >= opts.MaxItems {
			hitLimit = true
			return
		}
		if it.CollectorScope == "" {
			it.CollectorScope = "app_deps"
		}
		if it.ItemType == "" {
			it.ItemType = "lang_pkg"
		}
		if it.SourcePkg == "" {
			it.SourcePkg = it.Name
		}
		if it.EVR == "" {
			it.EVR = it.Version
		}
		if it.Arch == "" {
			it.Arch = runtime.GOARCH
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
		dedup := strings.ToLower(it.Ecosystem + "|" + it.Name + "|" + it.Version + "|" + it.InstallPath)
		if seen[dedup] {
			return
		}
		seen[dedup] = true
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		if it.SHA256 == "" && it.InstallPath != "" {
			it.SHA256 = getSHA(it.InstallPath)
		}
		it.UpdatedAt = now
		items = append(items, it)
	}

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if shouldSkipScanDir(path, d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if filesScanned >= opts.MaxFiles || len(items) >= opts.MaxItems {
				hitLimit = true
				return filepath.SkipAll
			}

			lower := strings.ToLower(d.Name())
			switch {
			case lower == "pom.xml":
				filesScanned++
				for _, it := range parseMavenPom(path) {
					addItem(it)
				}
			case lower == "build.gradle" || lower == "build.gradle.kts":
				filesScanned++
				for _, it := range parseGradleFile(path) {
					addItem(it)
				}
			case strings.HasSuffix(lower, ".jar"):
				filesScanned++
				for _, it := range parseJarFile(path) {
					addItem(it)
				}
			case strings.HasSuffix(lower, ".war") || strings.HasSuffix(lower, ".ear"):
				filesScanned++
				for _, it := range parseWarOrEarFile(path) {
					addItem(it)
				}
			case lower == "package-lock.json":
				filesScanned++
				for _, it := range parsePackageLock(path) {
					addItem(it)
				}
			case lower == "yarn.lock":
				filesScanned++
				for _, it := range parseYarnLock(path) {
					addItem(it)
				}
			case lower == "pnpm-lock.yaml":
				filesScanned++
				for _, it := range parsePnpmLock(path) {
					addItem(it)
				}
			case lower == "package.json":
				filesScanned++
				for _, it := range parsePackageJSON(path) {
					addItem(it)
				}
			case lower == "requirements.txt":
				filesScanned++
				for _, it := range parseRequirementsTxt(path) {
					addItem(it)
				}
			case lower == "poetry.lock":
				filesScanned++
				for _, it := range parsePoetryLock(path) {
					addItem(it)
				}
			case lower == "metadata" && strings.Contains(strings.ToLower(path), ".dist-info"):
				filesScanned++
				if it, ok := parsePythonDistInfo(path); ok {
					addItem(it)
				}
			case strings.HasSuffix(lower, ".deps.json"):
				filesScanned++
				for _, it := range parseDotNetDepsJSON(path) {
					addItem(it)
				}
			case lower == "cargo.lock":
				filesScanned++
				for _, it := range parseCargoLock(path) {
					addItem(it)
				}
			case lower == "composer.lock":
				filesScanned++
				for _, it := range parseComposerLock(path) {
					addItem(it)
				}
			case lower == "gemfile.lock":
				filesScanned++
				for _, it := range parseGemfileLock(path) {
					addItem(it)
				}
			default:
				if isCandidateGoBinary(path, d, lower) {
					filesScanned++
					for _, it := range parseGoBinary(path) {
						addItem(it)
					}
				}
			}
			return nil
		})
		if hitLimit {
			break
		}
	}

	if hitLimit {
		return items, "partial"
	}
	return items, "ok"
}

func shouldSkipScanDir(fullPath, dirName string) bool {
	lowerName := strings.ToLower(dirName)
	lowerPath := strings.ToLower(filepath.ToSlash(fullPath))

	switch lowerName {
	case ".git", "containerd", "docker", "overlay2", "$recycle.bin", "system volume information":
		return true
	}

	if runtime.GOOS == "windows" {
		if strings.Contains(lowerPath, "/windows/winsxs") ||
			strings.Contains(lowerPath, "/windows/system32/driverstore") ||
			strings.Contains(lowerPath, "/windows/temp") ||
			strings.Contains(lowerPath, "/appdata/local/temp") ||
			strings.Contains(lowerPath, "/node_modules/.cache") {
			return true
		}
		return false
	}

	switch lowerPath {
	case "/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker", "/var/lib/containerd":
		return true
	}
	if strings.HasPrefix(lowerPath, "/proc/") ||
		strings.HasPrefix(lowerPath, "/sys/") ||
		strings.HasPrefix(lowerPath, "/dev/") ||
		strings.HasPrefix(lowerPath, "/run/") ||
		strings.Contains(lowerPath, "/var/lib/docker/") ||
		strings.Contains(lowerPath, "/var/lib/containerd/") ||
		strings.Contains(lowerPath, "/node_modules/.cache") {
		return true
	}
	return false
}

func resolveAppScanRoots(opts AppScanOptions) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		if fi, err := os.Stat(clean); err == nil && fi.IsDir() {
			seen[key] = true
			out = append(out, clean)
		}
	}

	// Explicit --scan-paths always takes priority when provided.
	if len(opts.CustomPaths) > 0 {
		for _, p := range opts.CustomPaths {
			add(p)
		}
		return out
	}

	if opts.DeepScan {
		if runtime.GOOS == "windows" {
			for drive := 'C'; drive <= 'Z'; drive++ {
				root := string(drive) + `:\`
				add(root)
			}
			// Fallback check A/B only if nothing else found.
			if len(out) == 0 {
				add(`A:\`)
				add(`B:\`)
			}
			return out
		}
		add("/")
		return out
	}

	// Targeted lightweight roots for scheduled delta ticks when --deep-scan is not active.
	if runtime.GOOS == "windows" {
		for _, p := range []string{`C:\Apps`, `C:\Projects`, `C:\inetpub`} {
			add(p)
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			add(filepath.Join(home, ".m2", "repository"))
		}
		if usersEntries, err := os.ReadDir(`C:\Users`); err == nil {
			for _, u := range usersEntries {
				if u.IsDir() {
					add(filepath.Join(`C:\Users`, u.Name(), ".m2", "repository"))
				}
			}
		}
	} else {
		for _, p := range []string{"/opt", "/srv", "/var/www", "/usr/local/www"} {
			add(p)
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			add(filepath.Join(home, ".m2", "repository"))
		}
		for _, usersRoot := range []string{"/home", "/Users"} {
			if entries, err := os.ReadDir(usersRoot); err == nil {
				for _, u := range entries {
					if u.IsDir() {
						add(filepath.Join(usersRoot, u.Name(), ".m2", "repository"))
					}
				}
			}
		}
	}
	return out
}

func isCandidateGoBinary(path string, d fs.DirEntry, lower string) bool {
	if strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".so") ||
		strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".sys") ||
		strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".cjs") || strings.HasSuffix(lower, ".ts") ||
		strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".xml") ||
		strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") ||
		strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".md") ||
		strings.HasSuffix(lower, ".log") || strings.HasSuffix(lower, ".html") ||
		strings.HasSuffix(lower, ".css") || strings.HasSuffix(lower, ".map") ||
		strings.HasSuffix(lower, ".png") || strings.HasSuffix(lower, ".jpg") ||
		strings.HasSuffix(lower, ".jpeg") || strings.HasSuffix(lower, ".gif") ||
		strings.HasSuffix(lower, ".svg") || strings.HasSuffix(lower, ".pdf") ||
		strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".xz") ||
		strings.HasSuffix(lower, ".bz2") || strings.HasSuffix(lower, ".7z") ||
		strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".go") ||
		strings.HasSuffix(lower, ".java") || strings.HasSuffix(lower, ".class") ||
		strings.HasSuffix(lower, ".csv") || strings.HasSuffix(lower, ".db") ||
		strings.HasSuffix(lower, ".sqlite") || strings.HasSuffix(lower, ".msi") ||
		strings.HasSuffix(lower, ".iso") || strings.HasSuffix(lower, ".vhd") ||
		strings.HasSuffix(lower, ".vhdx") || strings.HasSuffix(lower, ".vmdk") {
		return false
	}
	fi, err := d.Info()
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	if fi.Size() < minGoBinaryBytes || fi.Size() > maxGoBinaryBytes {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.HasSuffix(lower, ".exe")
	}
	// On Unix, require an executable permission bit.
	return fi.Mode()&0o111 != 0
}

func parseGoBinary(path string) []models.InventoryItem {
	bi, err := buildinfo.ReadFile(path)
	if err != nil || bi == nil {
		return nil
	}
	var out []models.InventoryItem
	if bi.Main.Path != "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "golang",
			Name:           bi.Main.Path,
			SourcePkg:      bi.Main.Path,
			PURLBase:       "pkg:golang/" + bi.Main.Path,
			Version:        strings.TrimPrefix(bi.Main.Version, "v"),
			EVR:            bi.Main.Version,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector":  "go_buildinfo",
				"go_version": bi.GoVersion,
				"main_mod":   true,
			},
		})
	}
	for _, dep := range bi.Deps {
		if dep == nil || dep.Path == "" {
			continue
		}
		target := dep
		if dep.Replace != nil && dep.Replace.Path != "" && dep.Replace.Version != "" {
			target = dep.Replace
		}
		if target.Version == "" || target.Version == "(devel)" {
			continue
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "golang",
			Name:           target.Path,
			SourcePkg:      target.Path,
			PURLBase:       "pkg:golang/" + target.Path,
			Version:        strings.TrimPrefix(target.Version, "v"),
			EVR:            target.Version,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector":  "go_buildinfo",
				"go_version": bi.GoVersion,
			},
		})
	}
	return out
}

type mavenPOM struct {
	Properties struct {
		Entries []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Dependencies []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"dependencies>dependency"`
}

func parseMavenPom(path string) []models.InventoryItem {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 2*1024*1024 {
		return nil
	}
	var pom mavenPOM
	if err := xml.Unmarshal(data, &pom); err != nil {
		return nil
	}
	props := make(map[string]string)
	for _, p := range pom.Properties.Entries {
		props[strings.TrimSpace(p.XMLName.Local)] = strings.TrimSpace(p.Value)
	}
	resolve := func(v string) string {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			key := strings.TrimSpace(v[2 : len(v)-1])
			if pv, ok := props[key]; ok {
				return pv
			}
		}
		return v
	}

	var out []models.InventoryItem
	for _, dep := range pom.Dependencies {
		art := strings.TrimSpace(dep.ArtifactID)
		grp := strings.TrimSpace(dep.GroupID)
		ver := resolve(dep.Version)
		if art == "" || ver == "" || strings.Contains(ver, "${") {
			continue
		}
		purl := "pkg:maven/" + art
		if grp != "" {
			purl = "pkg:maven/" + grp + "/" + art
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "maven",
			Name:           art,
			SourcePkg:      grp + ":" + art,
			PURLBase:       purl,
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata: map[string]any{
				"collector": "maven_pom",
				"group_id":  grp,
			},
		})
	}
	return out
}

func parseGradleFile(path string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []models.InventoryItem
	seen := make(map[string]bool)
	sc := bufio.NewScanner(io.LimitReader(f, 512*1024))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "*") {
			continue
		}
		matches := gradleCoordRe.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			grp, art, ver := m[1], m[2], m[3]
			if strings.Contains(ver, "$") || grp == "" || art == "" {
				continue
			}
			k := grp + ":" + art + ":" + ver
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, models.InventoryItem{
				CollectorScope: "app_deps",
				ItemType:       "lang_pkg",
				Ecosystem:      "maven",
				Name:           art,
				SourcePkg:      grp + ":" + art,
				PURLBase:       "pkg:maven/" + grp + "/" + art,
				Version:        ver,
				EVR:            ver,
				InstallPath:    path,
				Confidence:     "inferred",
				Metadata: map[string]any{
					"collector": "gradle",
					"group_id":  grp,
				},
			})
		}
		if m := gradleMapDepRe.FindStringSubmatch(line); len(m) == 4 {
			grp, art, ver := m[1], m[2], m[3]
			if !strings.Contains(ver, "$") {
				k := grp + ":" + art + ":" + ver
				if !seen[k] {
					seen[k] = true
					out = append(out, models.InventoryItem{
						CollectorScope: "app_deps",
						ItemType:       "lang_pkg",
						Ecosystem:      "maven",
						Name:           art,
						SourcePkg:      grp + ":" + art,
						PURLBase:       "pkg:maven/" + grp + "/" + art,
						Version:        ver,
						EVR:            ver,
						InstallPath:    path,
						Confidence:     "inferred",
						Metadata: map[string]any{
							"collector": "gradle_map",
							"group_id":  grp,
						},
					})
				}
			}
		}
	}
	return out
}

func extractMavenPropsFromZip(zr *zip.Reader, installPath, collector string) []models.InventoryItem {
	var out []models.InventoryItem
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties") {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			props := make(map[string]string)
			sc := bufio.NewScanner(io.LimitReader(rc, 64*1024))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if k, v, ok := strings.Cut(line, "="); ok {
					props[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			_ = rc.Close()
			art := props["artifactId"]
			grp := props["groupId"]
			ver := props["version"]
			if art != "" && ver != "" {
				purl := "pkg:maven/" + art
				if grp != "" {
					purl = "pkg:maven/" + grp + "/" + art
				}
				out = append(out, models.InventoryItem{
					CollectorScope: "app_deps",
					ItemType:       "lang_pkg",
					Ecosystem:      "maven",
					Name:           art,
					SourcePkg:      grp + ":" + art,
					PURLBase:       purl,
					Version:        ver,
					EVR:            ver,
					InstallPath:    installPath,
					Confidence:     "exact",
					Metadata: map[string]any{
						"collector": collector,
						"group_id":  grp,
					},
				})
			}
		}
	}
	return out
}

func parseJarFile(path string) []models.InventoryItem {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > maxArchiveBytes {
		return nil
	}
	if zr, err := zip.OpenReader(path); err == nil {
		defer zr.Close()
		if out := extractMavenPropsFromZip(&zr.Reader, path, "jar_pom_properties"); len(out) > 0 {
			return out
		}
	}
	return jarFilenameFallback(path, path, "jar_filename")
}

func parseWarOrEarFile(path string) []models.InventoryItem {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > maxArchiveBytes {
		return nil
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return jarFilenameFallback(path, path, "archive_filename")
	}
	defer zr.Close()

	var out []models.InventoryItem
	out = append(out, extractMavenPropsFromZip(&zr.Reader, path, "war_pom_properties")...)

	nestedCount := 0
	for _, f := range zr.File {
		if nestedCount >= maxNestedJars {
			break
		}
		lowerName := strings.ToLower(f.Name)
		isNestedJar := strings.HasSuffix(lowerName, ".jar") &&
			(strings.HasPrefix(lowerName, "web-inf/lib/") || strings.HasPrefix(lowerName, "lib/") || strings.Count(lowerName, "/") <= 1)
		if !isNestedJar {
			continue
		}
		if f.UncompressedSize64 > maxNestedJarBytes {
			continue
		}
		nestedCount++
		nestedPath := path + "!" + f.Name
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, maxNestedJarBytes+1))
		_ = rc.Close()
		if err != nil || int64(len(raw)) > maxNestedJarBytes {
			continue
		}
		if nzr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); err == nil {
			found := extractMavenPropsFromZip(nzr, nestedPath, "nested_jar_pom_properties")
			if len(found) > 0 {
				out = append(out, found...)
				continue
			}
		}
		out = append(out, jarFilenameFallback(f.Name, nestedPath, "nested_jar_filename")...)
	}

	if len(out) == 0 {
		out = append(out, jarFilenameFallback(path, path, "archive_filename")...)
	}
	return out
}

func jarFilenameFallback(nameForMatch, installPath, collector string) []models.InventoryItem {
	base := filepath.Base(nameForMatch)
	if m := jarVersionRe.FindStringSubmatch(base); len(m) == 3 {
		art, ver := m[1], m[2]
		return []models.InventoryItem{{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "maven",
			Name:           art,
			SourcePkg:      art,
			PURLBase:       "pkg:maven/" + art,
			Version:        ver,
			EVR:            ver,
			InstallPath:    installPath,
			Confidence:     "inferred",
			Metadata: map[string]any{
				"collector": collector,
			},
		}}
	}
	return nil
}

func parsePackageLock(path string) []models.InventoryItem {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 10*1024*1024 {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}

	var out []models.InventoryItem
	for k, v := range lock.Packages {
		if k == "" || v.Version == "" || !strings.Contains(k, "node_modules/") {
			continue
		}
		idx := strings.LastIndex(k, "node_modules/")
		name := k[idx+len("node_modules/"):]
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "npm",
			Name:           name,
			SourcePkg:      name,
			Version:        v.Version,
			EVR:            v.Version,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "package_lock"},
		})
	}
	if len(out) == 0 {
		for name, v := range lock.Dependencies {
			if v.Version == "" {
				continue
			}
			out = append(out, models.InventoryItem{
				CollectorScope: "app_deps",
				ItemType:       "lang_pkg",
				Ecosystem:      "npm",
				Name:           name,
				SourcePkg:      name,
				Version:        v.Version,
				EVR:            v.Version,
				InstallPath:    path,
				Confidence:     "exact",
				Metadata:       map[string]any{"collector": "package_lock_v1"},
			})
		}
	}
	return out
}

func parseYarnLock(path string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []models.InventoryItem
	var curName string
	sc := bufio.NewScanner(io.LimitReader(f, 10*1024*1024))
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Header line starts at column 0 and ends with ":"
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") && strings.HasSuffix(trimmed, ":") {
			curName = parseYarnHeaderName(strings.TrimSuffix(trimmed, ":"))
			continue
		}
		if curName == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "version ") || strings.HasPrefix(trimmed, "version:") {
			ver := strings.TrimPrefix(trimmed, "version:")
			ver = strings.TrimPrefix(ver, "version ")
			ver = strings.Trim(strings.TrimSpace(ver), `"'`)
			if ver != "" {
				out = append(out, models.InventoryItem{
					CollectorScope: "app_deps",
					ItemType:       "lang_pkg",
					Ecosystem:      "npm",
					Name:           curName,
					SourcePkg:      curName,
					Version:        ver,
					EVR:            ver,
					InstallPath:    path,
					Confidence:     "exact",
					Metadata:       map[string]any{"collector": "yarn_lock"},
				})
				curName = ""
			}
		}
	}
	return out
}

func parseYarnHeaderName(header string) string {
	// Take the first selector when multiple ranges are comma-separated.
	first := strings.Split(header, ",")[0]
	first = strings.Trim(strings.TrimSpace(first), `"'`)
	if first == "" {
		return ""
	}
	// Handle Yarn Berry "@scope/pkg@npm:^1.0.0" and Yarn v1 "@scope/pkg@^1.0.0" or "lodash@^4.17.21".
	if strings.HasPrefix(first, "@") {
		if idx := strings.Index(first[1:], "@"); idx > 0 {
			return first[:idx+1]
		}
		return ""
	}
	if idx := strings.IndexByte(first, '@'); idx > 0 {
		return first[:idx]
	}
	return first
}

func parsePnpmLock(path string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []models.InventoryItem
	inPackages := false
	sc := bufio.NewScanner(io.LimitReader(f, 10*1024*1024))
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			inPackages = trimmed == "packages:"
			continue
		}
		if !inPackages {
			continue
		}
		// Match top-level entries under packages: (2-space indent) ending with ':'
		if strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "   ") && strings.HasSuffix(trimmed, ":") {
			entry := strings.Trim(strings.TrimSuffix(trimmed, ":"), `"'`)
			entry = strings.TrimPrefix(entry, "/")
			// Strip peer-dep suffix "(...)" or "_..." in pnpm v6/v9 keys.
			if idx := strings.IndexByte(entry, '('); idx > 0 {
				entry = entry[:idx]
			}
			var name, ver string
			if strings.HasPrefix(entry, "@") {
				if idx := strings.Index(entry[1:], "@"); idx > 0 {
					name = entry[:idx+1]
					ver = entry[idx+2:]
				}
			} else if idx := strings.IndexByte(entry, '@'); idx > 0 {
				name = entry[:idx]
				ver = entry[idx+1:]
			} else if idx := strings.LastIndexByte(entry, '/'); idx > 0 {
				name = entry[:idx]
				ver = entry[idx+1:]
			}
			if idx := strings.IndexByte(ver, '_'); idx > 0 {
				ver = ver[:idx]
			}
			if name != "" && ver != "" && (ver[0] >= '0' && ver[0] <= '9') {
				out = append(out, models.InventoryItem{
					CollectorScope: "app_deps",
					ItemType:       "lang_pkg",
					Ecosystem:      "npm",
					Name:           name,
					SourcePkg:      name,
					Version:        ver,
					EVR:            ver,
					InstallPath:    path,
					Confidence:     "exact",
					Metadata:       map[string]any{"collector": "pnpm_lock"},
				})
			}
		}
	}
	return out
}

func parsePackageJSON(path string) []models.InventoryItem {
	if strings.Contains(strings.ToLower(path), "node_modules") {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 512*1024 {
		return nil
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil
	}
	var out []models.InventoryItem
	for name, rawVer := range pkg.Dependencies {
		ver := strings.TrimLeft(strings.TrimSpace(rawVer), "^~>=< ")
		if ver == "" || strings.ContainsAny(ver, "* xX") {
			continue
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "npm",
			Name:           name,
			SourcePkg:      name,
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "inferred",
			Metadata:       map[string]any{"collector": "package_json"},
		})
	}
	return out
}

func parseRequirementsTxt(path string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []models.InventoryItem
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		name, ver, ok := strings.Cut(line, "==")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if b := strings.Index(name, "["); b > 0 {
			name = strings.TrimSpace(name[:b])
		}
		ver = strings.TrimSpace(ver)
		if name == "" || ver == "" {
			continue
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "pypi",
			Name:           name,
			SourcePkg:      name,
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "requirements_txt"},
		})
	}
	return out
}

func parsePoetryLock(path string) []models.InventoryItem {
	return parseSimpleTomlPackages(path, "pypi", "poetry_lock")
}

func parseCargoLock(path string) []models.InventoryItem {
	return parseSimpleTomlPackages(path, "cargo", "cargo_lock")
}

func parseSimpleTomlPackages(path, ecosystem, collector string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []models.InventoryItem
	inPkg := false
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			out = append(out, models.InventoryItem{
				CollectorScope: "app_deps",
				ItemType:       "lang_pkg",
				Ecosystem:      ecosystem,
				Name:           name,
				SourcePkg:      name,
				Version:        ver,
				EVR:            ver,
				InstallPath:    path,
				Confidence:     "exact",
				Metadata:       map[string]any{"collector": collector},
			})
		}
		name, ver = "", ""
	}

	sc := bufio.NewScanner(io.LimitReader(f, 10*1024*1024))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[[package]]" {
			flush()
			inPkg = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			inPkg = false
			continue
		}
		if !inPkg {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
	}
	flush()
	return out
}

func parsePythonDistInfo(path string) (models.InventoryItem, bool) {
	f, err := os.Open(path)
	if err != nil {
		return models.InventoryItem{}, false
	}
	defer f.Close()
	var name, ver string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	if name == "" || ver == "" {
		return models.InventoryItem{}, false
	}
	return models.InventoryItem{
		CollectorScope: "app_deps",
		ItemType:       "lang_pkg",
		Ecosystem:      "pypi",
		Name:           name,
		SourcePkg:      name,
		Version:        ver,
		EVR:            ver,
		InstallPath:    filepath.Dir(path),
		Confidence:     "exact",
		Metadata:       map[string]any{"collector": "python_dist_info"},
	}, true
}

func parseDotNetDepsJSON(path string) []models.InventoryItem {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 5*1024*1024 {
		return nil
	}
	var deps struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(data, &deps); err != nil {
		return nil
	}
	var out []models.InventoryItem
	for key, meta := range deps.Libraries {
		if strings.EqualFold(meta.Type, "project") {
			continue
		}
		name, ver, ok := strings.Cut(key, "/")
		if !ok || name == "" || ver == "" {
			continue
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "nuget",
			Name:           name,
			SourcePkg:      name,
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "dotnet_deps_json"},
		})
	}
	return out
}

func parseComposerLock(path string) []models.InventoryItem {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 5*1024*1024 {
		return nil
	}
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	var out []models.InventoryItem
	for _, p := range lock.Packages {
		ver := strings.TrimPrefix(strings.TrimSpace(p.Version), "v")
		if p.Name == "" || ver == "" {
			continue
		}
		out = append(out, models.InventoryItem{
			CollectorScope: "app_deps",
			ItemType:       "lang_pkg",
			Ecosystem:      "composer",
			Name:           p.Name,
			SourcePkg:      p.Name,
			Version:        ver,
			EVR:            ver,
			InstallPath:    path,
			Confidence:     "exact",
			Metadata:       map[string]any{"collector": "composer_lock"},
		})
	}
	return out
}

func parseGemfileLock(path string) []models.InventoryItem {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []models.InventoryItem
	inSpecs := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if inSpecs && trimmed == "" {
			inSpecs = false
			continue
		}
		if !inSpecs {
			continue
		}
		if !strings.HasPrefix(raw, "    ") || strings.HasPrefix(raw, "      ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") {
			name := fields[0]
			ver := strings.Trim(fields[1], "()")
			if name != "" && ver != "" {
				out = append(out, models.InventoryItem{
					CollectorScope: "app_deps",
					ItemType:       "lang_pkg",
					Ecosystem:      "gem",
					Name:           name,
					SourcePkg:      name,
					Version:        ver,
					EVR:            ver,
					InstallPath:    path,
					Confidence:     "exact",
					Metadata:       map[string]any{"collector": "gemfile_lock"},
				})
			}
		}
	}
	return out
}

func sha256FileSmall(path string) string {
	// Skip synthetic nested paths like foo.war!WEB-INF/lib/bar.jar
	if strings.Contains(path, "!") {
		return ""
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() > maxSHA256Bytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
