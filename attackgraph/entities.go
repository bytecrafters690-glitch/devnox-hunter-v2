package attackgraph

// Milestone D.1: first-class typed graph entities and relationships.
//
// The legacy path analyser above works on lightweight node keys. This file adds
// the persisted, provenance-bearing model: every entity and every relationship
// carries a stable id, source, confidence, verification state, evidence
// references and (when persisted) first/last-seen timestamps. The same builder
// that produces paths also emits this typed snapshot, so the visual graph can
// never disagree with the path ranking.
//
// Entities and relationships are still derived only from recorded facts.
// IAM/identity material that the task database does not record can be supplied
// explicitly through Input.ExtraEntities / Input.ExtraRelationships (the ingest
// endpoint); nothing is invented from finding text.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EntityKind extensions for identity and control-plane material. Asset-backed
// kinds reuse the asset type strings so the visual graph joins cleanly.
const (
	KindIdentity      Kind = "identity"
	KindIAMRole       Kind = "iam_role"
	KindPermission    Kind = "permission"
	KindGroup         Kind = "group"
	KindTrust         Kind = "trust"
	KindControl       Kind = "control"
	KindBoundary      Kind = "boundary"
	KindCloudResource Kind = "cloud_resource"
)

// State is the verification state of one entity or relationship. It reuses the
// attack-path vocabulary and adds "inferred" to distinguish topology that was
// derived (for example a host named only by a DNS record) from a directly
// observed fact.
type State = ValidationState

const StateInferred State = "inferred"

// RelationshipType is the typed, directed meaning of an edge.
type RelationshipType string

const (
	RelContains         RelationshipType = "contains"
	RelResolvesTo       RelationshipType = "resolves_to"
	RelExposes          RelationshipType = "exposes"
	RelHosts            RelationshipType = "hosts"
	RelHasFinding       RelationshipType = "has_finding"
	RelStoresCredential RelationshipType = "stores_credential"
	RelHasCredential    RelationshipType = "has_credential"
	RelAuthenticatesTo  RelationshipType = "authenticates_to"
	RelMemberOf         RelationshipType = "member_of"
	RelGrants           RelationshipType = "grants"
	RelCanAssume        RelationshipType = "can_assume"
	RelTrusts           RelationshipType = "trusts"
	RelProtects         RelationshipType = "protects"
	RelWithinBoundary   RelationshipType = "within_boundary"
	RelReachableVia     RelationshipType = "reachable_via"
	RelCovers           RelationshipType = "covers"
	RelAssociatedWith   RelationshipType = "associated_with"
)

// EvidenceRef is a durable pointer to the recorded material that supports an
// entity or relationship. Ref never contains a credential secret.
type EvidenceRef struct {
	Kind           string `json:"kind"`
	Ref            string `json:"ref,omitempty"`
	Hash           string `json:"hash,omitempty"`
	AssetID        int64  `json:"asset_id,omitempty"`
	FindingID      int64  `json:"finding_id,omitempty"`
	VerificationID int64  `json:"verification_id,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Entity is one typed graph node.
type Entity struct {
	StableID    string         `json:"id"`
	Kind        Kind           `json:"kind"`
	Label       string         `json:"label"`
	AssetID     int64          `json:"asset_id,omitempty"`
	FindingID   int64          `json:"finding_id,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	Source      string         `json:"source"`
	Confidence  float64        `json:"confidence"`
	State       State          `json:"state"`
	Evidence    []EvidenceRef  `json:"evidence,omitempty"`
	Explanation string         `json:"explanation,omitempty"`
	Ingested    bool           `json:"ingested,omitempty"`
	FirstSeen   *time.Time     `json:"first_seen,omitempty"`
	LastSeen    *time.Time     `json:"last_seen,omitempty"`
}

// Relationship is one typed, directed edge. Cost is the traversal cost used by
// path discovery; it is bounded so an ingested edge cannot distort ranking.
type Relationship struct {
	StableID    string           `json:"id"`
	From        string           `json:"from"`
	To          string           `json:"to"`
	Type        RelationshipType `json:"type"`
	Source      string           `json:"source"`
	Confidence  float64          `json:"confidence"`
	State       State            `json:"state"`
	Evidence    []EvidenceRef    `json:"evidence,omitempty"`
	Explanation string           `json:"explanation,omitempty"`
	Cost        float64          `json:"cost,omitempty"`
	Ingested    bool             `json:"ingested,omitempty"`
	FirstSeen   *time.Time       `json:"first_seen,omitempty"`
	LastSeen    *time.Time       `json:"last_seen,omitempty"`
}

var entityKinds = map[Kind]bool{
	KindRootDomain: true, KindSubdomain: true, KindIP: true, KindHost: true,
	KindService: true, KindEndpoint: true, KindApp: true, KindCredential: true,
	KindFinding: true, KindIdentity: true, KindIAMRole: true, KindPermission: true,
	KindGroup: true, KindTrust: true, KindControl: true, KindBoundary: true,
	KindCloudResource: true,
}

var relationshipTypes = map[RelationshipType]bool{
	RelContains: true, RelResolvesTo: true, RelExposes: true, RelHosts: true,
	RelHasFinding: true, RelStoresCredential: true, RelHasCredential: true,
	RelAuthenticatesTo: true, RelMemberOf: true, RelGrants: true,
	RelCanAssume: true, RelTrusts: true, RelProtects: true,
	RelWithinBoundary: true, RelReachableVia: true, RelCovers: true,
	RelAssociatedWith: true,
}

// ValidEntityKind reports whether k is a supported entity kind.
func ValidEntityKind(k Kind) bool { return entityKinds[k] }

// ValidRelationshipType reports whether t is a supported relationship type.
func ValidRelationshipType(t RelationshipType) bool { return relationshipTypes[t] }

// ValidateEntity enforces the evidence contract: a validated (or partially
// validated) entity must cite at least one recorded evidence reference, and
// every entity must name its source.
func ValidateEntity(e Entity) error {
	if strings.TrimSpace(e.StableID) == "" {
		return errors.New("entity needs a stable id")
	}
	if len(e.StableID) > 200 {
		return errors.New("entity stable id is too long")
	}
	if !ValidEntityKind(e.Kind) {
		return fmt.Errorf("unknown entity kind %q", e.Kind)
	}
	if !ValidState(e.State) {
		return fmt.Errorf("invalid entity state %q", e.State)
	}
	if strings.TrimSpace(e.Source) == "" {
		return errors.New("entity needs a source")
	}
	if e.Confidence < 0 || e.Confidence > 1 {
		return errors.New("entity confidence must be between 0 and 1")
	}
	if e.Confidence == 0 {
		return errors.New("entity needs a confidence above zero")
	}
	if (e.State == StateValidated || e.State == StatePartiallyValidated) && len(e.Evidence) == 0 {
		return errors.New("a validated entity must cite evidence")
	}
	return nil
}

// ValidateRelationship rejects unknown types, self-loops and validated edges
// without evidence. The lookup must resolve both endpoints.
func ValidateRelationship(r Relationship, lookup func(string) (Entity, bool)) error {
	if strings.TrimSpace(r.From) == "" || strings.TrimSpace(r.To) == "" {
		return errors.New("relationship needs both endpoints")
	}
	if r.From == r.To {
		return fmt.Errorf("relationship %s cannot be a self-loop", r.From)
	}
	if !ValidRelationshipType(r.Type) {
		return fmt.Errorf("unknown relationship type %q", r.Type)
	}
	if !ValidState(r.State) {
		return fmt.Errorf("invalid relationship state %q", r.State)
	}
	if strings.TrimSpace(r.Source) == "" {
		return errors.New("relationship needs a source")
	}
	if r.Confidence < 0 || r.Confidence > 1 {
		return errors.New("relationship confidence must be between 0 and 1")
	}
	if r.Confidence == 0 {
		return errors.New("relationship needs a confidence above zero")
	}
	if (r.State == StateValidated || r.State == StatePartiallyValidated) && len(r.Evidence) == 0 {
		return errors.New("a validated relationship must cite evidence")
	}
	if r.Cost < 0 || r.Cost > 10 {
		return errors.New("relationship cost must be between 0 and 10")
	}
	if lookup != nil {
		if _, ok := lookup(r.From); !ok {
			return fmt.Errorf("relationship source %q is not in the graph", r.From)
		}
		if _, ok := lookup(r.To); !ok {
			return fmt.Errorf("relationship destination %q is not in the graph", r.To)
		}
	}
	return nil
}

func relationshipID(r Relationship) string {
	if strings.TrimSpace(r.StableID) != "" {
		return r.StableID
	}
	return r.From + "|" + string(r.Type) + "|" + r.To
}

func entityImpact(k Kind, attrs map[string]any) float64 {
	if v, ok := attrFloat(attrs, "impact"); ok && v >= 0 && v <= 10 {
		return v
	}
	switch k {
	case KindIdentity:
		return 5.0
	case KindIAMRole:
		return 5.5
	case KindPermission:
		return 6.0
	case KindGroup:
		return 3.0
	case KindTrust:
		return 4.0
	case KindCloudResource:
		return 5.0
	}
	return 0
}

func attrFloat(attrs map[string]any, key string) (float64, bool) {
	v, ok := attrs[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func attrBool(attrs map[string]any, key string) bool {
	v, ok := attrs[key]
	if !ok {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true") || b == "1"
	}
	return false
}

func relationshipCost(t RelationshipType, given float64) float64 {
	if given > 0 {
		return given
	}
	switch t {
	case RelMemberOf:
		return 0.2
	case RelGrants:
		return 0.35
	case RelCanAssume:
		return 0.45
	case RelAuthenticatesTo:
		return 0.5
	case RelTrusts:
		return 0.65
	case RelAssociatedWith:
		return 0.8
	}
	return 0.5
}

// addExtras merges explicitly supplied identity/control-plane material into the
// traversal graph. Rejected, blocked and stale relationships are retained for
// the typed snapshot but never traversed.
func (b *builder) addExtras(entities []Entity, relationships []Relationship, observedAt time.Time, staleAfter time.Duration) {
	if staleAfter <= 0 {
		staleAfter = 30 * 24 * time.Hour
	}
	sortedEntities := append([]Entity(nil), entities...)
	sort.Slice(sortedEntities, func(i, j int) bool { return sortedEntities[i].StableID < sortedEntities[j].StableID })

	known := func(id string) (Entity, bool) {
		if n := b.g.node(id); n != nil {
			return b.entityOfNode(n), true
		}
		return Entity{}, false
	}
	extraByID := map[string]Entity{}
	for _, e := range sortedEntities {
		e.StableID = strings.TrimSpace(e.StableID)
		if err := ValidateEntity(e); err != nil {
			b.notes = append(b.notes, "ignored ingested entity "+e.StableID+": "+err.Error())
			continue
		}
		extraByID[e.StableID] = e
		if b.g.node(e.StableID) != nil {
			// A derived node wins over an ingested duplicate: facts are not
			// overwritten by operator-supplied attributes.
			b.notes = append(b.notes, "ingested entity "+e.StableID+" already exists as a derived node; derived facts kept")
			continue
		}
		n := &graphNode{
			key: e.StableID, kind: e.Kind, label: e.Label,
			assetID: e.AssetID, findingID: e.FindingID,
			impact:     entityImpact(e.Kind, e.Attributes),
			signals:    []string{"ingested " + string(e.Kind)},
			state:      e.State,
			source:     e.Source,
			evidence:   e.Evidence,
			attributes: e.Attributes,
			extra:      true,
			exposed:    attrBool(e.Attributes, "exposed"),
		}
		if n.kind == KindCredential || n.kind == KindFinding || n.kind == KindApp {
			n.exposed = false
		}
		b.g.addNode(n)
	}

	sortedRels := append([]Relationship(nil), relationships...)
	sort.Slice(sortedRels, func(i, j int) bool { return relationshipID(sortedRels[i]) < relationshipID(sortedRels[j]) })
	for _, r := range sortedRels {
		r.StableID = relationshipID(r)
		if err := ValidateRelationship(r, known); err != nil {
			b.notes = append(b.notes, "ignored ingested relationship "+r.StableID+": "+err.Error())
			continue
		}
		if r.LastSeen != nil && !r.LastSeen.IsZero() && !observedAt.IsZero() &&
			observedAt.Sub(*r.LastSeen) > staleAfter {
			r.State = StateUnknown
			r.Explanation = strings.TrimSpace(r.Explanation + " (stale observation ignored for traversal)")
			b.inactive = append(b.inactive, r)
			b.notes = append(b.notes, "stale ingested relationship "+r.StableID+" was not traversed")
			continue
		}
		switch r.State {
		case StateRejected, StateBlocked, StateUnknown:
			b.inactive = append(b.inactive, r)
			continue
		}
		from, to := b.g.node(r.From), b.g.node(r.To)
		if from == nil || to == nil {
			b.inactive = append(b.inactive, r)
			continue
		}
		if inactiveState(from.state) || inactiveState(to.state) {
			b.inactive = append(b.inactive, r)
			continue
		}
		b.g.addTypedEdge(r.From, r.To, string(r.Type), relationshipCost(r.Type, r.Cost),
			r.Confidence, r.State, r.Source, r.Evidence)
	}
}

func inactiveState(s State) bool {
	return s == StateRejected || s == StateBlocked
}

// entityOfNode converts a derived or ingested node into the typed model.
func (b *builder) entityOfNode(n *graphNode) Entity {
	e := Entity{
		StableID: n.key, Kind: n.kind, Label: n.label,
		AssetID: n.assetID, FindingID: n.findingID,
		Confidence: 0.8, State: StateInferred, Source: "derivation",
	}
	if n.extra {
		e.Source = n.source
		e.State = n.state
		e.Confidence = 1
		e.Ingested = true
		e.Evidence = append([]EvidenceRef(nil), n.evidence...)
		e.Explanation = "explicitly ingested " + string(n.kind)
		if n.attributes != nil {
			e.Attributes = n.attributes
		}
	} else {
		switch {
		case n.assetID > 0:
			e.Source = "assets"
			e.State = StateValidated
			e.Confidence = 1
			e.Evidence = []EvidenceRef{{Kind: "asset", Ref: "asset:" + strconv.FormatInt(n.assetID, 10), AssetID: n.assetID}}
			e.Explanation = "recorded asset row " + strconv.FormatInt(n.assetID, 10)
		case n.findingID > 0:
			e.Source = "findings"
			e.Confidence = n.confidence()
			e.Evidence = []EvidenceRef{{Kind: "finding", Ref: "finding:" + strconv.FormatInt(n.findingID, 10), FindingID: n.findingID}}
			switch {
			case n.state == StateValidated || n.state == StateBlocked || n.state == StateHypothesized:
				e.State = n.state
			default:
				e.State = StateHypothesized
			}
			e.Explanation = "recorded finding; the vulnerability is not proven by the row itself"
		case strings.HasPrefix(n.key, "b:"):
			e.Source = "assets"
			e.State = StateValidated
			e.Confidence = 1
			e.Attributes = n.attributes
			seg, _ := n.attributes["segment"].(string)
			e.Evidence = []EvidenceRef{{Kind: "asset", Ref: "segment:" + seg, Note: "recorded assets.c_segment"}}
			e.Explanation = "network boundary recorded on its member assets; co-membership is not reachability"
		case strings.HasPrefix(n.key, "u:"):
			e.Source = "task_credentials"
			e.State = StateValidated
			e.Confidence = 1
			e.Attributes = n.attributes
			e.Evidence = []EvidenceRef{{Kind: "task_credentials", Ref: n.key, Note: "account derived from a stored credential; secret never loaded"}}
			e.Explanation = "account identity derived from a stored task credential"
		case strings.HasPrefix(n.key, "c:"):
			e.Source = "task_credentials"
			e.State = StateValidated
			e.Confidence = 1
			e.Evidence = []EvidenceRef{{Kind: "credential", Ref: n.key, Note: "secret never loaded"}}
			e.Explanation = "stored task credential (secret excluded)"
		default:
			e.Source = "derivation"
			e.State = StateInferred
			e.Confidence = 0.8
			e.Evidence = []EvidenceRef{{Kind: "derivation", Ref: n.key, Note: "derived from recorded topology"}}
			e.Explanation = "derived from recorded topology; no direct observation row"
		}
	}
	if b.observedAt != nil {
		t := *b.observedAt
		e.FirstSeen, e.LastSeen = &t, &t
	}
	return e
}

// confidence returns the finding state confidence encoded by the builder.
func (n *graphNode) confidence() float64 {
	if n.state == StateValidated {
		return confVerifiedFinding
	}
	if n.state == StateBlocked {
		return confBlocked
	}
	return confUnverified
}

// typedSnapshot renders the analysed graph as typed entities and relationships
// and computes a timestamp-free digest for snapshot dedupe.
func (b *builder) typedSnapshot() ([]Entity, []Relationship, string) {
	entities := make([]Entity, 0, len(b.g.order))
	for _, key := range b.g.order {
		n := b.g.node(key)
		if n == nil {
			continue
		}
		entities = append(entities, b.entityOfNode(n))
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].StableID < entities[j].StableID })

	byID := map[string]Entity{}
	for _, e := range entities {
		byID[e.StableID] = e
	}
	rels := make([]Relationship, 0, len(b.g.edges)+len(b.inactive))
	for _, e := range b.g.edges {
		from, to := byID[e.from], byID[e.to]
		rt := typedRel(e.rel)
		r := Relationship{
			StableID: e.from + "|" + string(rt) + "|" + e.to,
			From:     e.from, To: e.to, Type: rt,
			Source: "derivation", Confidence: e.confidence, Cost: e.cost,
			State: relationshipState(e, from, to),
		}
		if e.source != "" {
			r.Source = e.source
		}
		if e.state != "" {
			r.State = e.state
		}
		if len(e.evidence) > 0 {
			r.Evidence = e.evidence
		} else {
			r.Evidence = mergeEvidence(from.Evidence, to.Evidence)
		}
		r.Explanation = relationshipExplanation(r.Type)
		if b.observedAt != nil {
			t := *b.observedAt
			r.FirstSeen, r.LastSeen = &t, &t
		}
		rels = append(rels, r)
	}
	for _, r := range b.inactive {
		r.StableID = relationshipID(r)
		if len(r.Evidence) == 0 {
			r.Evidence = mergeEvidence(byID[r.From].Evidence, byID[r.To].Evidence)
		}
		rels = append(rels, r)
	}
	sort.Slice(rels, func(i, j int) bool { return rels[i].StableID < rels[j].StableID })
	return entities, rels, graphDigest(entities, rels)
}

// typedRel maps the legacy traversal relation strings onto the typed vocabulary.
func typedRel(rel string) RelationshipType {
	switch rel {
	case "contains":
		return RelContains
	case "resolves_to":
		return RelResolvesTo
	case "stores_credential":
		return RelStoresCredential
	case "compromised_by":
		return RelHasFinding
	}
	return RelationshipType(rel)
}

func relationshipState(e graphEdge, from, to Entity) State {
	if from.State == StateRejected || to.State == StateRejected {
		return StateRejected
	}
	if from.State == StateBlocked || to.State == StateBlocked {
		return StateBlocked
	}
	switch typedRel(e.rel) {
	case RelHasFinding:
		switch to.State {
		case StateValidated:
			return StateValidated
		case StateBlocked:
			return StateBlocked
		default:
			return StateHypothesized
		}
	case RelStoresCredential, RelContains, RelResolvesTo:
		if from.State == StateValidated && to.State == StateValidated {
			return StateValidated
		}
		return StateInferred
	}
	return StateInferred
}

func relationshipExplanation(t RelationshipType) string {
	switch t {
	case RelContains:
		return "recorded containment (host/service/endpoint topology)"
	case RelResolvesTo:
		return "recorded DNS resolution or IP binding"
	case RelStoresCredential:
		return "a stored credential is bound to this host"
	case RelHasFinding:
		return "a recorded finding is bound to this asset; the vulnerability is only validated by verification"
	case RelMemberOf:
		return "explicit group membership"
	case RelGrants:
		return "explicit permission grant"
	case RelCanAssume:
		return "explicit role assumption path"
	case RelTrusts:
		return "explicit trust relationship"
	case RelAuthenticatesTo:
		return "explicit authentication relationship"
	case RelWithinBoundary:
		return "the asset is recorded in this network segment (not proof of lateral reachability)"
	case RelAssociatedWith:
		return "recorded association between two entities of the same source"
	}
	return "typed relationship"
}

func mergeEvidence(a, b []EvidenceRef) []EvidenceRef {
	if len(a) == 0 {
		return append([]EvidenceRef(nil), b...)
	}
	out := append([]EvidenceRef(nil), a...)
	seen := map[string]bool{}
	for _, e := range out {
		seen[e.Kind+"|"+e.Ref] = true
	}
	for _, e := range b {
		if !seen[e.Kind+"|"+e.Ref] {
			out = append(out, e)
		}
	}
	return out
}

func graphDigest(entities []Entity, relationships []Relationship) string {
	type digestEntity struct {
		ID         string         `json:"id"`
		Kind       Kind           `json:"kind"`
		Label      string         `json:"label"`
		Attributes map[string]any `json:"attributes,omitempty"`
		Source     string         `json:"source"`
		Confidence float64        `json:"confidence"`
		State      State          `json:"state"`
		Evidence   []EvidenceRef  `json:"evidence,omitempty"`
	}
	type digestRel struct {
		ID         string           `json:"id"`
		From       string           `json:"from"`
		To         string           `json:"to"`
		Type       RelationshipType `json:"type"`
		Source     string           `json:"source"`
		Confidence float64          `json:"confidence"`
		State      State            `json:"state"`
		Cost       float64          `json:"cost,omitempty"`
	}
	de := make([]digestEntity, 0, len(entities))
	for _, e := range entities {
		de = append(de, digestEntity{e.StableID, e.Kind, e.Label, e.Attributes, e.Source, e.Confidence, e.State, e.Evidence})
	}
	dr := make([]digestRel, 0, len(relationships))
	for _, r := range relationships {
		dr = append(dr, digestRel{r.StableID, r.From, r.To, r.Type, r.Source, r.Confidence, r.State, r.Cost})
	}
	raw, err := json.Marshal(struct {
		Entities      []digestEntity `json:"entities"`
		Relationships []digestRel    `json:"relationships"`
	}{de, dr})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
