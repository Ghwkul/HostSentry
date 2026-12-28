package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/patchguard/patchguard/internal/models"
)

// MakeItemKey computes a stable deterministic key for an inventory item.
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

// ComputeSnapshotHash returns a canonical SHA-256 hash over all items in a scope.
// Item order does not affect the resulting hash.
func ComputeSnapshotHash(items []models.InventoryItem) string {
	lines := make([]string, 0, len(items))
	for _, it := range items {
		line := strings.Join([]string{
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
		}, "|")
		lines = append(lines, line)
	}
	sort.Strings(lines)

	h := sha256.New()
	for _, l := range lines {
		_, _ = h.Write([]byte(l))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildReport constructs an InventoryReport for a collector scope and indicates whether
// it should be transmitted (true when forced, non-ok status, first scan, or hash changed).
func BuildReport(
	st *State,
	scope string,
	osInfo models.AssetContext,
	items []models.InventoryItem,
	status string,
	forceFull bool,
) (models.InventoryReport, bool) {
	agentID, assetID, _, _ := st.Snapshot()
	prevSeq, baseHash := st.ScopeState(scope)
	resultHash := ComputeSnapshotHash(items)

	deltaMode := "delta"
	if forceFull || baseHash == "" {
		deltaMode = "full"
	}

	changed := forceFull || baseHash == "" || resultHash != baseHash || status != "ok"
	report := models.InventoryReport{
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
	}
	return report, changed
}
