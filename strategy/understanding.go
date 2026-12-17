// Milestone D: evidence-provenanced target understanding.
//
// Intelligence is built only from rows the platform recorded plus optional agent
// signals. Every item names its source, discovery method, first/last observation
// and verification class, so a reader can tell a confirmed fact from a strong or
// weak inference and from an explicit unknown. The digest deliberately excludes
// last-seen timestamps: re-observing the same facts is not a new understanding
// and must not create a new strategy version.
package strategy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// IntelClass is the evidence class of one item.
type IntelClass string

const (
	IntelConfirmed  IntelClass = "confirmed"
	IntelStrong     IntelClass = "strong_inference"
	IntelWeak       IntelClass = "weak_inference"
	IntelContradict IntelClass = "contradicted"
	IntelUnknown    IntelClass = "unknown"
)

// ValidIntelClass reports whether c is a class the UI and API may receive.
func ValidIntelClass(c IntelClass) bool {
	switch c {
	case IntelConfirmed, IntelStrong, IntelWeak, IntelContradict, IntelUnknown:
		return true
	}
	return false
}

// Additional property kinds understood by Milestone D. The Milestone B kinds
// (kind/host/endpoint/technology/service/auth) keep their existing meaning.
const (
	PropVulnerability = "vulnerability"
	PropAsset         = "asset"
)

// IntelItem is one understanding item with its provenance.
type IntelItem struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Value        string     `json:"value"`
	AssetID      int64      `json:"asset_id,omitempty"`
	Source       string     `json:"source"`
	Method       string     `json:"method"`
	Class        IntelClass `json:"class"`
	Verification string     `json:"verification"`
	Confidence   float64    `json:"confidence"`
	FirstSeen    time.Time  `json:"first_seen,omitempty"`
	LastSeen     time.Time  `json:"last_seen,omitempty"`
	Evidence     []string   `json:"evidence,omitempty"`
	Notes        []string   `json:"notes,omitempty"`
}

// Understanding is the classified, evidence-backed view of one target.
type Understanding struct {
	TaskID      int64          `json:"task_id"`
	Target      string         `json:"target,omitempty"`
	GeneratedAt time.Time      `json:"generated_at"`
	Items       []IntelItem    `json:"items"`
	Unknown     []Unknown      `json:"unknown"`
	Counts      map[string]int `json:"counts"`
	Digest      string         `json:"digest"`
}

// Count returns the number of items in one class.
func (u Understanding) Count(c IntelClass) int { return u.Counts[string(c)] }

// BuildUnderstanding classifies every recorded property and vulnerability into
// an evidence class. It never upgrades an inference to a confirmed fact.
func BuildUnderstanding(in Input) Understanding {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	u := Understanding{TaskID: in.TaskID, Target: strings.TrimSpace(in.Target),
		GeneratedAt: now, Counts: map[string]int{}}
	seen := map[string]bool{}
	add := func(it IntelItem) {
		it.Value = strings.TrimSpace(it.Value)
		if it.Value == "" {
			return
		}
		if it.AssetID <= 0 {
			it.ID = itemID(it.Kind, it.Value, 0)
		} else {
			it.ID = itemID(it.Kind, it.Value, it.AssetID)
		}
		if seen[it.ID] {
			// One value on one asset is one item; keep the stronger class and the
			// earliest first-seen, newest last-seen.
			for i := range u.Items {
				if u.Items[i].ID != it.ID {
					continue
				}
				if classRank(it.Class) > classRank(u.Items[i].Class) {
					u.Items[i].Class = it.Class
					u.Items[i].Confidence = it.Confidence
					u.Items[i].Verification = it.Verification
				}
				if !it.FirstSeen.IsZero() && (u.Items[i].FirstSeen.IsZero() || it.FirstSeen.Before(u.Items[i].FirstSeen)) {
					u.Items[i].FirstSeen = it.FirstSeen
				}
				if it.LastSeen.After(u.Items[i].LastSeen) {
					u.Items[i].LastSeen = it.LastSeen
				}
				u.Items[i].Evidence = cleanStrings(append(u.Items[i].Evidence, it.Evidence...))
				u.Items[i].Notes = cleanStrings(append(u.Items[i].Notes, it.Notes...))
				return
			}
		}
		seen[it.ID] = true
		u.Items = append(u.Items, it)
	}

	for _, a := range in.Assets {
		seenAt := a.LastSeen.UTC()
		if seenAt.IsZero() {
			seenAt = now
		}
		src := fmt.Sprintf("asset:%d", a.ID)
		addRow := func(kind, value string) {
			add(IntelItem{Kind: kind, Value: value, AssetID: a.ID, Source: src,
				Method: "observed_asset_row", Class: IntelConfirmed, Verification: string(ConfirmConfirmed),
				Confidence: 0.9, FirstSeen: seenAt, LastSeen: seenAt,
				Evidence: []string{fmt.Sprintf("%s type=%s", src, a.Type)}})
		}
		addRow(PropAsset, a.Type)
		addRow(PropKind, a.Type)
		addRow(PropHost, a.Domain)
		addRow(PropHost, a.RootDomain)
		addRow(PropHost, a.IP)
		addRow(PropEndpoint, a.URL)
		addRow(PropService, a.ServiceType)
		addRow(PropService, a.ServiceName)
		if a.ServiceType != "" && a.Port > 0 {
			addRow(PropService, fmt.Sprintf("%s/%d", a.ServiceType, a.Port))
		}
		for _, t := range a.Technologies {
			addRow(PropTechnology, t)
		}
		for _, x := range a.Auth {
			addRow(PropAuth, x)
		}
	}

	for _, sig := range in.Signals {
		class := IntelStrong
		confidence := 0.55
		verification := string(ConfirmInferred)
		switch strings.ToLower(strings.TrimSpace(sig.Verification)) {
		case string(ConfirmConfirmed):
			class, confidence, verification = IntelConfirmed, 0.85, string(ConfirmConfirmed)
		case string(ConfirmContradicted):
			class, confidence, verification = IntelContradict, 0.15, string(ConfirmContradicted)
		}
		src := strings.TrimSpace(sig.Source)
		if src == "" {
			src = "agent"
		}
		add(IntelItem{Kind: strings.TrimSpace(sig.Kind), Value: sig.Value, Source: src,
			Method: "agent_signal", Class: class, Verification: verification, Confidence: confidence,
			FirstSeen: now, LastSeen: now, Evidence: []string{"signal from " + src}})
	}

	for _, f := range in.Findings {
		fact := findingFact(f)
		class := IntelWeak
		confidence := 0.4
		notes := []string{"a scanner claim is not a confirmed weakness"}
		switch {
		case fact.Contradicted:
			class, confidence = IntelContradict, 0.15
			notes = []string{"verification or retest contradicts the finding"}
		case fact.Confirmed:
			class, confidence = IntelConfirmed, 0.9
			notes = []string{"a completed verification or retest supports the finding"}
		case strings.EqualFold(strings.TrimSpace(f.Status), "confirmed"):
			class, confidence = IntelStrong, 0.6
			notes = []string{"an operator marked the finding confirmed; no verification verdict is recorded"}
		}
		if strings.EqualFold(strings.TrimSpace(f.Verification), "blocked") {
			class, confidence = IntelWeak, 0.2
			notes = []string{"the verification was blocked; absence is not proven"}
		}
		label := firstNonEmpty(f.VulnClass, f.Name, fmt.Sprintf("finding %d", f.ID))
		add(IntelItem{Kind: PropVulnerability, Value: label, AssetID: firstAsset(f.AssetIDs),
			Source: fmt.Sprintf("finding:%d", f.ID), Method: "scanner_or_agent_finding",
			Class: class, Verification: fact.Verification, Confidence: confidence,
			FirstSeen: f.CreatedAt, LastSeen: f.CreatedAt,
			Evidence: []string{fmt.Sprintf("finding:%d (verification=%s, retest=%s)", f.ID, fact.Verification, fact.Retest)},
			Notes:    notes})
	}

	sort.SliceStable(u.Items, func(i, j int) bool {
		if u.Items[i].Kind != u.Items[j].Kind {
			return u.Items[i].Kind < u.Items[j].Kind
		}
		if strings.ToLower(u.Items[i].Value) != strings.ToLower(u.Items[j].Value) {
			return strings.ToLower(u.Items[i].Value) < strings.ToLower(u.Items[j].Value)
		}
		return u.Items[i].AssetID < u.Items[j].AssetID
	})
	for _, it := range u.Items {
		u.Counts[string(it.Class)]++
		u.Counts["total"]++
	}

	intel := BuildIntelligence(in)
	u.Unknown = intel.Unknown
	u.Digest = digestUnderstanding(u)
	return u
}

func itemID(kind, value string, assetID int64) string {
	return fmt.Sprintf("%s|%s|%d", kind, strings.ToLower(strings.TrimSpace(value)), assetID)
}

func firstAsset(ids []int64) int64 {
	if len(ids) == 0 {
		return 0
	}
	return ids[0]
}

func classRank(c IntelClass) int {
	switch c {
	case IntelConfirmed:
		return 4
	case IntelStrong:
		return 3
	case IntelWeak:
		return 2
	case IntelContradict:
		return 1
	}
	return 0
}

func digestUnderstanding(u Understanding) string {
	var b strings.Builder
	for _, it := range u.Items {
		fmt.Fprintf(&b, "%s=%s|%s|%.2f;", it.Kind, strings.ToLower(it.Value), it.Class, it.Confidence)
	}
	for _, un := range u.Unknown {
		fmt.Fprintf(&b, "u=%s;", strings.ToLower(un.Area))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}

// ChangeKind is how one understanding item changed between two snapshots.
type ChangeKind string

const (
	ChangeAdded        ChangeKind = "added"
	ChangeStrengthened ChangeKind = "strengthened"
	ChangeWeakened     ChangeKind = "weakened"
	ChangeContradicted ChangeKind = "contradicted"
	ChangeRemoved      ChangeKind = "removed"
)

// IntelChange is one evolution between snapshots.
type IntelChange struct {
	ItemID        string     `json:"item_id"`
	Kind          string     `json:"kind"`
	Value         string     `json:"value"`
	AssetID       int64      `json:"asset_id,omitempty"`
	Change        ChangeKind `json:"change"`
	PreviousClass IntelClass `json:"previous_class,omitempty"`
	Class         IntelClass `json:"class"`
	Why           string     `json:"why"`
	// StrategyRelevant reports whether the change can alter a decision. A pure
	// "seen again" refresh is not relevant and must not create a new version.
	StrategyRelevant bool `json:"strategy_relevant"`
}

// CompareUnderstanding diffs two snapshots. The same facts observed again
// produce no change at all. A class move is reported even when the value did not
// change, because a hypothesis becoming confirmed (or contradicted) changes what
// the planner may do.
func CompareUnderstanding(prev, next Understanding) []IntelChange {
	prevByID := make(map[string]IntelItem, len(prev.Items))
	for _, it := range prev.Items {
		prevByID[it.ID] = it
	}
	nextByID := make(map[string]IntelItem, len(next.Items))
	for _, it := range next.Items {
		nextByID[it.ID] = it
	}
	var out []IntelChange
	for _, it := range next.Items {
		old, ok := prevByID[it.ID]
		if !ok {
			out = append(out, IntelChange{ItemID: it.ID, Kind: it.Kind, Value: it.Value,
				AssetID: it.AssetID, Change: ChangeAdded, Class: it.Class,
				Why: "newly recorded observation", StrategyRelevant: strategyRelevantKind(it.Kind)})
			continue
		}
		change := IntelChange{ItemID: it.ID, Kind: it.Kind, Value: it.Value, AssetID: it.AssetID,
			PreviousClass: old.Class, Class: it.Class}
		switch {
		case classRank(it.Class) > classRank(old.Class):
			change.Change = ChangeStrengthened
			change.Why = fmt.Sprintf("evidence class moved from %s to %s", old.Class, it.Class)
			change.StrategyRelevant = true
		case it.Class == IntelContradict && old.Class != IntelContradict:
			change.Change = ChangeContradicted
			change.Why = "later evidence contradicts the earlier observation"
			change.StrategyRelevant = true
		case classRank(it.Class) < classRank(old.Class):
			change.Change = ChangeWeakened
			change.Why = fmt.Sprintf("evidence class moved from %s to %s", old.Class, it.Class)
			change.StrategyRelevant = true
		case it.Confidence-old.Confidence >= 0.1 || old.Confidence-it.Confidence >= 0.1:
			if it.Confidence > old.Confidence {
				change.Change = ChangeStrengthened
			} else {
				change.Change = ChangeWeakened
			}
			change.Why = fmt.Sprintf("confidence moved from %.2f to %.2f", old.Confidence, it.Confidence)
			change.StrategyRelevant = true
		default:
			// Seen again with the same class and confidence: not a change.
			continue
		}
		out = append(out, change)
	}
	for _, it := range prev.Items {
		if _, ok := nextByID[it.ID]; !ok {
			out = append(out, IntelChange{ItemID: it.ID, Kind: it.Kind, Value: it.Value,
				AssetID: it.AssetID, Change: ChangeRemoved, PreviousClass: it.Class, Class: IntelUnknown,
				Why: "the item is no longer supported by recorded rows", StrategyRelevant: strategyRelevantKind(it.Kind)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Change != out[j].Change {
			return out[i].Change < out[j].Change
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value)
	})
	return out
}

// RelevantChanges filters a diff to the changes that may alter a decision.
func RelevantChanges(changes []IntelChange) []IntelChange {
	out := make([]IntelChange, 0, len(changes))
	for _, c := range changes {
		if c.StrategyRelevant {
			out = append(out, c)
		}
	}
	return out
}

func strategyRelevantKind(kind string) bool {
	switch kind {
	case PropKind, PropHost, PropEndpoint, PropTechnology, PropService, PropAuth,
		PropVulnerability, PropAsset:
		return true
	}
	return false
}
