package cve

import (
	"strconv"
	"strings"
	"unicode"
)

// CompareVersion compares version strings a and b using ecosystem-specific rules.
// It returns -1 if a < b, 0 if a == b, and 1 if a > b.
func CompareVersion(scheme, a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}

	switch normalizeScheme(scheme) {
	case "dpkg":
		return compareDpkg(a, b)
	case "rpm":
		return compareRPM(a, b)
	case "semver":
		return compareSemVer(a, b)
	case "apk":
		return compareAPK(a, b)
	default:
		return compareGeneric(a, b)
	}
}

// IsVersionAffected evaluates whether an installed version falls inside affectedRange
// or is strictly older than fixedVersion under the given version scheme.
//
// Supported affectedRange syntax:
//   - Empty string: falls back to implicit "< fixedVersion" (unless fixedVersion is empty/"none"/"unfixed").
//   - Comparisons: "< X", "<= X", "> X", ">= X", "= X", "== X".
//   - Conjunctions (AND): comma-separated or space-separated (e.g., ">= 1.18.0, < 1.18.0-6ubuntu14.5").
//   - Disjunctions (OR): separated by "||" (e.g., ">=18.0.0 <18.2.1 || >=19.0.0 <19.2.5").
func IsVersionAffected(scheme, installed, affectedRange, fixedVersion string) bool {
	installed = strings.TrimSpace(installed)
	if installed == "" || strings.EqualFold(installed, "unknown") {
		return false
	}

	affectedRange = strings.TrimSpace(affectedRange)
	fixedVersion = strings.TrimSpace(fixedVersion)

	if affectedRange != "" {
		branches := strings.Split(affectedRange, "||")
		for _, branch := range branches {
			clauses := splitRangeClauses(branch)
			if len(clauses) == 0 {
				continue
			}
			matched := true
			for _, clause := range clauses {
				if !evalClause(scheme, installed, clause) {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}

	if fixedVersion == "" ||
		strings.EqualFold(fixedVersion, "none") ||
		strings.EqualFold(fixedVersion, "unfixed") ||
		strings.EqualFold(fixedVersion, "n/a") {
		return false
	}

	return CompareVersion(scheme, installed, fixedVersion) < 0
}

func normalizeScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "dpkg", "deb", "debian", "ubuntu":
		return "dpkg"
	case "rpm", "el", "rhel", "alma", "almalinux", "rocky", "centos", "fedora", "suse", "sles":
		return "rpm"
	case "semver", "npm", "go", "golang", "cargo", "rust", "nuget":
		return "semver"
	case "apk", "alpine":
		return "apk"
	default:
		return "generic"
	}
}

type rangeClause struct {
	op  string
	ver string
}

func splitRangeClauses(branch string) []rangeClause {
	// Normalize commas to spaces so both ">=1.0, <2.0" and ">= 1.0 < 2.0" work uniformly.
	cleaned := strings.ReplaceAll(branch, ",", " ")
	tokens := strings.Fields(cleaned)
	var clauses []rangeClause

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		op, rest := parseOpPrefix(tok)
		if op == "" {
			// Bare version token treated as exact match.
			clauses = append(clauses, rangeClause{op: "=", ver: tok})
			continue
		}
		if rest != "" {
			clauses = append(clauses, rangeClause{op: op, ver: rest})
			continue
		}
		if i+1 < len(tokens) {
			i++
			clauses = append(clauses, rangeClause{op: op, ver: tokens[i]})
		}
	}
	return clauses
}

func parseOpPrefix(tok string) (op, rest string) {
	for _, candidate := range []string{">=", "<=", "==", "!=", ">", "<", "="} {
		if strings.HasPrefix(tok, candidate) {
			return candidate, strings.TrimSpace(tok[len(candidate):])
		}
	}
	return "", tok
}

func evalClause(scheme, installed string, c rangeClause) bool {
	cmp := CompareVersion(scheme, installed, c.ver)
	switch c.op {
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	case "=", "==":
		return cmp == 0
	case "!=":
		return cmp != 0
	default:
		return false
	}
}

// --- Debian / Ubuntu dpkg EVR comparison ---

func splitEpoch(v string) (uint64, string) {
	if idx := strings.IndexByte(v, ':'); idx > 0 {
		if ep, err := strconv.ParseUint(v[:idx], 10, 64); err == nil {
			return ep, v[idx+1:]
		}
	}
	return 0, v
}

func splitEVR(v string) (epoch uint64, upstream, rev string) {
	epoch, rem := splitEpoch(v)
	if idx := strings.LastIndexByte(rem, '-'); idx >= 0 {
		return epoch, rem[:idx], rem[idx+1:]
	}
	return epoch, rem, ""
}

func compareDpkg(a, b string) int {
	epA, upA, revA := splitEVR(a)
	epB, upB, revB := splitEVR(b)

	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	if c := compareDpkgPart(upA, upB); c != 0 {
		return c
	}
	return compareDpkgPart(revA, revB)
}

func dpkgCharOrder(c byte) int {
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return int(c)
	}
	return int(c) + 256
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func compareDpkgPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Compare non-digit prefixes according to dpkgCharOrder.
		for (ia < len(a) && !isASCIIDigit(a[ia])) || (ib < len(b) && !isASCIIDigit(b[ib])) {
			var ca, cb byte
			if ia < len(a) && !isASCIIDigit(a[ia]) {
				ca = a[ia]
			}
			if ib < len(b) && !isASCIIDigit(b[ib]) {
				cb = b[ib]
			}
			oa, ob := dpkgCharOrder(ca), dpkgCharOrder(cb)
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
			if ia < len(a) && !isASCIIDigit(a[ia]) {
				ia++
			}
			if ib < len(b) && !isASCIIDigit(b[ib]) {
				ib++
			}
		}

		// Compare numeric segments ignoring leading zeros.
		sa := ia
		for ia < len(a) && isASCIIDigit(a[ia]) {
			ia++
		}
		sb := ib
		for ib < len(b) && isASCIIDigit(b[ib]) {
			ib++
		}
		if c := compareNumericStrings(a[sa:ia], b[sb:ib]); c != 0 {
			return c
		}
	}
	return 0
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// --- RPM EVR comparison (rpmvercmp semantics with ~ and ^) ---

func compareRPM(a, b string) int {
	epA, verA, relA := splitEVR(a)
	epB, verB, relB := splitEVR(b)

	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	if c := compareRPMPart(verA, verB); c != 0 {
		return c
	}
	return compareRPMPart(relA, relB)
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func compareRPMPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isASCIIAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isASCIIAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}

		// Handle tilde (pre-release sorts before everything including EOS).
		if (ia < len(a) && a[ia] == '~') || (ib < len(b) && b[ib] == '~') {
			if ia >= len(a) || a[ia] != '~' {
				return 1
			}
			if ib >= len(b) || b[ib] != '~' {
				return -1
			}
			ia++
			ib++
			continue
		}

		// Handle caret (post-release snapshot sorts after EOS, before other segments).
		if (ia < len(a) && a[ia] == '^') || (ib < len(b) && b[ib] == '^') {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if a[ia] != '^' {
				return 1
			}
			if b[ib] != '^' {
				return -1
			}
			ia++
			ib++
			continue
		}

		if ia >= len(a) || ib >= len(b) {
			break
		}

		sa, sb := ia, ib
		isNum := false
		if isASCIIDigit(a[ia]) {
			isNum = true
			for ia < len(a) && isASCIIDigit(a[ia]) {
				ia++
			}
			for ib < len(b) && isASCIIDigit(b[ib]) {
				ib++
			}
		} else {
			for ia < len(a) && isASCIIAlpha(a[ia]) {
				ia++
			}
			for ib < len(b) && isASCIIAlpha(b[ib]) {
				ib++
			}
		}

		segA, segB := a[sa:ia], b[sb:ib]
		if len(segB) == 0 {
			// Numeric segments are always newer than alpha segments.
			if isNum {
				return 1
			}
			return -1
		}

		if isNum {
			if c := compareNumericStrings(segA, segB); c != 0 {
				return c
			}
		} else {
			if segA < segB {
				return -1
			}
			if segA > segB {
				return 1
			}
		}
	}

	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

// --- SemVer 2.0 comparison ---

func compareSemVer(a, b string) int {
	coreA, preA := splitSemVer(a)
	coreB, preB := splitSemVer(b)

	partsA := strings.Split(coreA, ".")
	partsB := strings.Split(coreB, ".")
	maxLen := len(partsA)
	if len(partsB) > maxLen {
		maxLen = len(partsB)
	}
	for i := 0; i < maxLen; i++ {
		pa, pb := "0", "0"
		if i < len(partsA) && partsA[i] != "" {
			pa = partsA[i]
		}
		if i < len(partsB) && partsB[i] != "" {
			pb = partsB[i]
		}
		if isAllDigits(pa) && isAllDigits(pb) {
			if c := compareNumericStrings(pa, pb); c != 0 {
				return c
			}
		} else if pa != pb {
			if pa < pb {
				return -1
			}
			return 1
		}
	}

	if preA == preB {
		return 0
	}
	// Release version > prerelease version.
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}

	idA := strings.Split(preA, ".")
	idB := strings.Split(preB, ".")
	minLen := len(idA)
	if len(idB) < minLen {
		minLen = len(idB)
	}
	for i := 0; i < minLen; i++ {
		if idA[i] == idB[i] {
			continue
		}
		numA, numB := isAllDigits(idA[i]), isAllDigits(idB[i])
		switch {
		case numA && numB:
			return compareNumericStrings(idA[i], idB[i])
		case numA:
			return -1
		case numB:
			return 1
		case idA[i] < idB[i]:
			return -1
		default:
			return 1
		}
	}
	if len(idA) < len(idB) {
		return -1
	}
	if len(idA) > len(idB) {
		return 1
	}
	return 0
}

func splitSemVer(v string) (core, pre string) {
	v = strings.TrimLeft(v, "vV")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		return v[:idx], v[idx+1:]
	}
	return v, ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

// --- Alpine APK comparison ---

type apkParsed struct {
	nums   []string
	letter byte
	suffix int
	sufNum string
	rev    uint64
}

func compareAPK(a, b string) int {
	pa, pb := parseAPK(a), parseAPK(b)

	maxLen := len(pa.nums)
	if len(pb.nums) > maxLen {
		maxLen = len(pb.nums)
	}
	for i := 0; i < maxLen; i++ {
		na, nb := "0", "0"
		if i < len(pa.nums) {
			na = pa.nums[i]
		}
		if i < len(pb.nums) {
			nb = pb.nums[i]
		}
		if c := compareNumericStrings(na, nb); c != 0 {
			return c
		}
	}
	if pa.letter != pb.letter {
		if pa.letter < pb.letter {
			return -1
		}
		return 1
	}
	if pa.suffix != pb.suffix {
		if pa.suffix < pb.suffix {
			return -1
		}
		return 1
	}
	if pa.sufNum != pb.sufNum {
		if c := compareNumericStrings(pa.sufNum, pb.sufNum); c != 0 {
			return c
		}
	}
	if pa.rev != pb.rev {
		if pa.rev < pb.rev {
			return -1
		}
		return 1
	}
	return 0
}

func parseAPK(v string) apkParsed {
	var p apkParsed
	// Extract -rN revision.
	if idx := strings.LastIndex(v, "-r"); idx >= 0 {
		if r, err := strconv.ParseUint(v[idx+2:], 10, 64); err == nil {
			p.rev = r
			v = v[:idx]
		}
	}
	// Extract optional suffix (_alpha, _beta, _pre, _rc, _cvs, _svn, _git, _hg, _p).
	if idx := strings.IndexByte(v, '_'); idx >= 0 {
		suf := v[idx+1:]
		v = v[:idx]
		i := 0
		for i < len(suf) && isASCIIAlpha(suf[i]) {
			i++
		}
		tag := strings.ToLower(suf[:i])
		p.sufNum = suf[i:]
		switch tag {
		case "alpha":
			p.suffix = -4
		case "beta":
			p.suffix = -3
		case "pre":
			p.suffix = -2
		case "rc":
			p.suffix = -1
		case "cvs":
			p.suffix = 1
		case "svn":
			p.suffix = 2
		case "git":
			p.suffix = 3
		case "hg":
			p.suffix = 4
		case "p":
			p.suffix = 5
		}
	}
	// Optional single trailing letter (e.g. openssl 1.1.1w).
	if len(v) > 0 && isASCIIAlpha(v[len(v)-1]) {
		p.letter = v[len(v)-1]
		v = v[:len(v)-1]
	}
	if v != "" {
		p.nums = strings.Split(v, ".")
	}
	return p
}

// --- Generic / Windows Build+UBR / PEP 440-friendly fallback comparison ---

func compareGeneric(a, b string) int {
	epA, remA := splitGenericEpoch(a)
	epB, remB := splitGenericEpoch(b)
	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	return compareRPMPart(strings.TrimLeft(remA, "vV"), strings.TrimLeft(remB, "vV"))
}

func splitGenericEpoch(v string) (uint64, string) {
	if idx := strings.IndexAny(v, ":!"); idx > 0 {
		allNum := true
		for _, r := range v[:idx] {
			if !unicode.IsDigit(r) {
				allNum = false
				break
			}
		}
		if allNum {
			if ep, err := strconv.ParseUint(v[:idx], 10, 64); err == nil {
				return ep, v[idx+1:]
			}
		}
	}
	return 0, v
}
