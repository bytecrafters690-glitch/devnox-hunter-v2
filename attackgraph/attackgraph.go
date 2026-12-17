// Package attackgraph builds an explainable, exploitability-weighted view of a
// task's recorded findings, assets and credentials. It answers one question:
// which verified findings form attack paths between an exposed asset and an
// asset that matters (a stored credential, an authenticated service, a database
// or an input-carrying endpoint)?
//
// The package is an analytics layer only. It never writes findings, never
// changes verification state and never sends traffic. Every edge is derived from
// a recorded fact (asset containment, DNS resolution, a credential's domain, a
// finding's asset binding); free-form finding text is never parsed into
// topology. An unverified finding is a hypothesis and never a compromise.
package attackgraph

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kind is the role of a graph node.
type Kind string

const (
	KindRootDomain Kind = "root_domain"
	KindSubdomain  Kind = "subdomain"
	KindIP         Kind = "ip"
	KindHost       Kind = "host" // host named by a URL/credential but with no asset row
	KindService    Kind = "service"
	KindEndpoint   Kind = "endpoint"
	KindApp        Kind = "app"
	KindCredential Kind = "credential"
	KindFinding    Kind = "finding"
)

// Asset is the subset of an assets row the graph uses. It deliberately carries
// no auth values: only whether authentication material exists.
type Asset struct {
	ID           int64
	Type         string
	CompanyID    int64
	Domain       string
	RootDomain   string
	IP           string
	URL          string
	Port         int
	ServiceType  string
	ServiceName  string
	AppName      string
	PageTitle    string
	RecordType   string
	RecordValues []string
	BoundDomains []string
	HasAuth      bool
	ParamCount   int
	Method       string

	// Segment is the recorded network segment (the assets.c_segment value).
	// It is topology, not evidence of reachability: the typed graph reports the
	// boundary an asset sits in but never treats co-membership as lateral access.
	Segment string
}

// Finding is the subset of a findings row the graph uses. Severity is the raw
// CVSS/severity band and is kept separate from the contextual risk score.
type Finding struct {
	ID           int64
	NodeID       int64
	Name         string
	VulnClass    string
	Severity     string
	Status       string // disposition (pending/confirmed/fixed/...)
	Verification string // verified|unverified|blocked|not_assessed|false_positive
	POE          int
	AssetIDs     []int64
	HasEvidence  bool
	Retest       string // latest completed retest verdict: reproduced|fixed|inconclusive|""
}

// Credential is a stored task credential. The secret is never loaded.
type Credential struct {
	ID       int64
	Domain   string
	Username string
	Source   string
}

// Input is the recorded material one graph is built from.
//
// ExtraEntities and ExtraRelationships carry explicitly ingested identity and
// control-plane material (identities, IAM roles, permissions, groups, trusts,
// controls, boundaries, cloud resources) that the task tables do not record.
// They are never inferred from free text and are always attributed to their
// source. ObservedAt stamps the typed snapshot; StaleAfter bounds how old an
// ingested observation may be before it stops contributing to paths.
type Input struct {
	TaskID             int64
	Assets             []Asset
	Findings           []Finding
	Credentials        []Credential
	ExtraEntities      []Entity
	ExtraRelationships []Relationship
	ObservedAt         time.Time
	StaleAfter         time.Duration
}

// Limits bound the size of the analysis so a large task cannot exhaust memory.
// Zero fields fall back to DefaultLimits.
type Limits struct {
	MaxAssets             int
	MaxFindings           int
	MaxCredentials        int
	MaxEntries            int
	MaxImpacts            int
	MaxPaths              int
	MaxAlternatives       int
	MaxAlternativeTargets int
	MaxHops               int
	MaxNodes              int
	MaxEdges              int
	TopFindings           int
}

// DefaultLimits are the bounds used by the agent tool and the report.
func DefaultLimits() Limits {
	return Limits{
		MaxAssets: 5000, MaxFindings: 2000, MaxCredentials: 2000,
		MaxEntries: 100, MaxImpacts: 300, MaxPaths: 120,
		MaxAlternatives: 3, MaxAlternativeTargets: 10,
		MaxHops: 16, MaxNodes: 30000, MaxEdges: 120000, TopFindings: 50,
	}
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxAssets <= 0 {
		l.MaxAssets = d.MaxAssets
	}
	if l.MaxFindings <= 0 {
		l.MaxFindings = d.MaxFindings
	}
	if l.MaxCredentials <= 0 {
		l.MaxCredentials = d.MaxCredentials
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxImpacts <= 0 {
		l.MaxImpacts = d.MaxImpacts
	}
	if l.MaxPaths <= 0 {
		l.MaxPaths = d.MaxPaths
	}
	if l.MaxAlternatives <= 0 {
		l.MaxAlternatives = d.MaxAlternatives
	}
	if l.MaxAlternativeTargets <= 0 {
		l.MaxAlternativeTargets = d.MaxAlternativeTargets
	}
	if l.MaxHops <= 0 {
		l.MaxHops = d.MaxHops
	}
	if l.MaxNodes <= 0 {
		l.MaxNodes = d.MaxNodes
	}
	if l.MaxEdges <= 0 {
		l.MaxEdges = d.MaxEdges
	}
	if l.TopFindings <= 0 {
		l.TopFindings = d.TopFindings
	}
	return l
}

// Step is one node on a path. Via names the relation from the previous step.
type Step struct {
	Key        string  `json:"key"`
	Kind       Kind    `json:"kind"`
	Label      string  `json:"label"`
	AssetID    int64   `json:"asset_id,omitempty"`
	FindingIDs []int64 `json:"finding_ids,omitempty"`
	Via        string  `json:"via,omitempty"`
	Cost       float64 `json:"cost"`
}

// Path is one ordered route from an entry asset to a target.
type Path struct {
	Rank             int     `json:"rank"`
	Entry            string  `json:"entry"`
	Target           string  `json:"target"`
	EntryLabel       string  `json:"entry_label"`
	TargetLabel      string  `json:"target_label"`
	Cost             float64 `json:"cost"`
	Confidence       float64 `json:"confidence"`
	Impact           float64 `json:"impact"`
	Score            float64 `json:"score"` // contextual risk, distinct from raw CVSS
	Compromised      bool    `json:"compromised"`
	Hypothesis       bool    `json:"hypothesis"`
	Alternative      bool    `json:"alternative,omitempty"`
	Hops             int     `json:"hops"`
	Findings         []int64 `json:"findings,omitempty"`
	VerifiedFindings []int64 `json:"verified_findings,omitempty"`
	Steps            []Step  `json:"steps"`
}

// ImpactAsset is one node worth reaching, with its best observed route.
type ImpactAsset struct {
	Key            string   `json:"key"`
	Kind           Kind     `json:"kind"`
	Label          string   `json:"label"`
	AssetID        int64    `json:"asset_id,omitempty"`
	Impact         float64  `json:"impact"`
	Signals        []string `json:"signals,omitempty"`
	Reachable      bool     `json:"reachable"`
	Compromised    bool     `json:"compromised"`
	Hypothesis     bool     `json:"hypothesis"`
	BestCost       float64  `json:"best_cost,omitempty"`
	BestConfidence float64  `json:"best_confidence,omitempty"`
	FindingIDs     []int64  `json:"finding_ids,omitempty"`
	PathIndex      int      `json:"path_index"` // index into Paths, -1 = reachability only
}

// FindingRank explains one finding's contribution to the graph.
type FindingRank struct {
	FindingID    int64   `json:"finding_id"`
	Name         string  `json:"name"`
	VulnClass    string  `json:"vuln_class,omitempty"`
	Severity     string  `json:"severity,omitempty"` // raw band, not the contextual score
	Verification string  `json:"verification"`
	POE          int     `json:"poe,omitempty"`
	AssetKey     string  `json:"asset_key,omitempty"`
	AssetLabel   string  `json:"asset_label,omitempty"`
	Impact       float64 `json:"impact"`
	Score        float64 `json:"score"`
	Paths        int     `json:"paths"`
	BestPath     int     `json:"best_path"` // index into Paths, -1 = none
	Why          string  `json:"why"`
}

// Exclusion records why a finding did not enter the graph.
type Exclusion struct {
	FindingID int64  `json:"finding_id"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
}

// Summary is the top-line count block.
type Summary struct {
	TaskID             int64 `json:"task_id"`
	Assets             int   `json:"assets"`
	Findings           int   `json:"findings"`
	Credentials        int   `json:"credentials"`
	Nodes              int   `json:"nodes"`
	Edges              int   `json:"edges"`
	Paths              int   `json:"paths"`
	VerifiedFindings   int   `json:"verified_findings"`
	UnverifiedFindings int   `json:"unverified_findings"`
	ExcludedFindings   int   `json:"excluded_findings"`
	CompromisedAssets  int   `json:"compromised_assets"`
	Hypotheses         int   `json:"hypotheses"`
	EntryPoints        int   `json:"entry_points"`
}

// Result is a deterministic snapshot. No timestamps are included so two runs over
// unchanged data produce identical output.
type Result struct {
	Summary        Summary       `json:"summary"`
	EntryPoints    []Step        `json:"entry_points"`
	ImpactAssets   []ImpactAsset `json:"impact_assets"`
	Paths          []Path        `json:"paths"`
	RankedFindings []FindingRank `json:"ranked_findings"`
	Hypotheses     []FindingRank `json:"hypotheses"`
	Excluded       []Exclusion   `json:"excluded,omitempty"`
	Notes          []string      `json:"notes,omitempty"`
	Truncated      bool          `json:"truncated"`

	// Typed, provenance-bearing graph. The same build that ranks the paths
	// emits these, so the visualization and the ranking cannot disagree.
	Entities      []Entity       `json:"entities"`
	Relationships []Relationship `json:"relationships"`
	GraphDigest   string         `json:"graph_digest"`
}

// ---------------------------------------------------------------------------
// weights: documented constants, not model output
// ---------------------------------------------------------------------------

const (
	costRootToHost      = 0.6 // discover a host under a root domain
	costHostToService   = 0.4 // a service on an already-reached host
	costServiceToEndpt  = 0.3 // an endpoint of a service
	costHostToEndpoint  = 0.8 // an endpoint with no matching service row is a costlier guess
	costResolve         = 0.5 // DNS resolution / IP binding (same host)
	costSegment         = 0.2 // asset → recorded network boundary (never traversed as lateral access)
	costCredential      = 0.2 // credential material stored on a reached host
	confFact            = 1.0
	confCredential      = 1.0
	confVerifiedFinding = 0.95
	confRetestRepro     = 1.0
	confUnverified      = 0.35
	confBlocked         = 0.25
	confNotAssessed     = 0.5

	impactCompromise       = 4.0 // a verified compromised host
	impactHypothesis       = 1.5 // an unverified finding's asset, hypothesis only
	impactAuthService      = 7.0
	impactDatabase         = 8.5
	impactEndpointParams   = 5.0
	impactMutatingEndpoint = 5.5
	impactApp              = 4.0
	impactCredential       = 6.5
)

// ---------------------------------------------------------------------------
// build
// ---------------------------------------------------------------------------

type graphNode struct {
	key              string
	kind             Kind
	label            string
	assetID          int64
	findingID        int64
	impact           float64
	signals          []string
	findings         []int64 // findings bound to this asset
	verifiedFindings []int64

	// typed-graph annotations (Milestone D.1)
	state      State
	source     string
	evidence   []EvidenceRef
	attributes map[string]any
	extra      bool
	exposed    bool
}

type graphEdge struct {
	from       string
	to         string
	rel        string
	cost       float64
	confidence float64

	// typed-graph annotations
	state    State
	source   string
	evidence []EvidenceRef
}

type graph struct {
	nodes     map[string]*graphNode
	order     []string
	edges     []graphEdge
	adj       map[string][]int
	edgeByID  map[string]int
	limits    Limits
	truncated bool
}

func newGraph(l Limits) *graph {
	return &graph{
		nodes:    map[string]*graphNode{},
		adj:      map[string][]int{},
		edgeByID: map[string]int{},
		limits:   l,
	}
}

func (g *graph) node(key string) *graphNode { return g.nodes[key] }

func (g *graph) addNode(n *graphNode) *graphNode {
	if n == nil || n.key == "" {
		return nil
	}
	if existing, ok := g.nodes[n.key]; ok {
		return existing
	}
	if len(g.nodes) >= g.limits.MaxNodes {
		g.truncated = true
		return nil
	}
	g.nodes[n.key] = n
	g.order = append(g.order, n.key)
	return n
}

func (g *graph) hasEdge(from, to, rel string) bool {
	_, ok := g.edgeByID[from+"\x00"+rel+"\x00"+to]
	return ok
}

func (g *graph) addEdge(from, to, rel string, cost, confidence float64) {
	if from == "" || to == "" || from == to {
		return
	}
	if g.nodes[from] == nil || g.nodes[to] == nil {
		return
	}
	key := from + "\x00" + rel + "\x00" + to
	if _, ok := g.edgeByID[key]; ok {
		return
	}
	if len(g.edges) >= g.limits.MaxEdges {
		g.truncated = true
		return
	}
	idx := len(g.edges)
	g.edges = append(g.edges, graphEdge{from: from, to: to, rel: rel, cost: cost, confidence: confidence})
	g.edgeByID[key] = idx
	g.adj[from] = append(g.adj[from], idx)
}

// addTypedEdge adds or annotates an edge with the typed graph metadata. An
// existing derived edge keeps its topology; only missing annotations are filled.
func (g *graph) addTypedEdge(from, to, rel string, cost, confidence float64, state State, source string, evidence []EvidenceRef) {
	if from == "" || to == "" || from == to {
		return
	}
	if g.nodes[from] == nil || g.nodes[to] == nil {
		return
	}
	key := from + "\x00" + rel + "\x00" + to
	if idx, ok := g.edgeByID[key]; ok {
		e := &g.edges[idx]
		if e.state == "" {
			e.state = state
		}
		if e.source == "" {
			e.source = source
		}
		if len(e.evidence) == 0 {
			e.evidence = evidence
		}
		return
	}
	g.addEdge(from, to, rel, cost, confidence)
	if idx, ok := g.edgeByID[key]; ok {
		e := &g.edges[idx]
		e.state = state
		e.source = source
		e.evidence = evidence
	}
}

func assetKey(id int64) string { return "a:" + strconv.FormatInt(id, 10) }

// Build computes the attack graph from recorded input. It is pure: the same
// input and limits always produce the same result.
func Build(in Input, limits Limits) *Result {
	l := limits.normalized()
	g := newGraph(l)
	b := &builder{
		g:             g,
		assets:        map[int64]Asset{},
		assetNodes:    map[int64]string{},
		domainNodes:   map[string]string{},
		rootNodes:     map[string]string{},
		ipNodes:       map[string]string{},
		serviceByHost: map[string][]string{},
		findingByID:   map[int64]Finding{},
		findingAssets: map[int64][]string{},
		excluded:      []Exclusion{},
		notes:         []string{},
	}
	if !in.ObservedAt.IsZero() {
		at := in.ObservedAt.UTC()
		b.observedAt = &at
	}

	assets := append([]Asset(nil), in.Assets...)
	sort.Slice(assets, func(i, j int) bool { return assets[i].ID < assets[j].ID })
	if len(assets) > l.MaxAssets {
		assets = assets[:l.MaxAssets]
		g.truncated = true
	}

	findings := append([]Finding(nil), in.Findings...)
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	if len(findings) > l.MaxFindings {
		findings = findings[:l.MaxFindings]
		g.truncated = true
	}

	creds := append([]Credential(nil), in.Credentials...)
	sort.Slice(creds, func(i, j int) bool { return creds[i].ID < creds[j].ID })
	if len(creds) > l.MaxCredentials {
		creds = creds[:l.MaxCredentials]
		g.truncated = true
	}

	for _, a := range assets {
		b.addAsset(a)
	}
	for _, a := range assets {
		b.linkAsset(a)
	}
	b.deriveBoundaries()
	b.addFindings(findings)
	b.addCredentials(creds)
	b.addExtras(in.ExtraEntities, in.ExtraRelationships, in.ObservedAt, in.StaleAfter)

	return b.finish(in.TaskID, len(assets), len(findings), len(creds))
}

type builder struct {
	g             *graph
	assets        map[int64]Asset
	assetNodes    map[int64]string
	domainNodes   map[string]string
	rootNodes     map[string]string
	ipNodes       map[string]string
	serviceByHost map[string][]string
	findingByID   map[int64]Finding
	findingAssets map[int64][]string
	excluded      []Exclusion
	notes         []string
	observedAt    *time.Time
	inactive      []Relationship
}

func (b *builder) addAsset(a Asset) {
	if a.ID <= 0 {
		return
	}
	key := assetKey(a.ID)
	n := &graphNode{key: key, kind: Kind(a.Type), label: assetLabel(a), assetID: a.ID}
	n.impact, n.signals = impactOf(a)
	b.g.addNode(n)
	if b.g.node(key) == nil {
		return
	}
	b.assets[a.ID] = a
	b.assetNodes[a.ID] = key
	switch a.Type {
	case "root_domain":
		if d := normDomain(a.Domain); d != "" {
			b.rootNodes[d] = key
			b.domainNodes[d] = key
		}
	case "subdomain":
		if d := normDomain(a.Domain); d != "" {
			b.domainNodes[d] = key
		}
	case "ip":
		if ip := normDomain(a.IP); ip != "" {
			b.ipNodes[ip] = key
		}
	case "service":
		host, _ := assetHost(a)
		if host != "" {
			b.serviceByHost[host] = append(b.serviceByHost[host], key)
		}
	}
}

func (b *builder) linkAsset(a Asset) {
	key := b.assetNodes[a.ID]
	if key == "" {
		return
	}
	switch a.Type {
	case "subdomain":
		if root := normDomain(a.RootDomain); root != "" {
			b.g.addEdge(b.rootNode(root), key, "contains", costRootToHost, confFact)
		}
		for _, v := range a.RecordValues {
			host := normDomain(v)
			if host == "" {
				continue
			}
			switch strings.ToUpper(strings.TrimSpace(a.RecordType)) {
			case "A", "AAAA":
				b.g.addEdge(key, b.ipNode(host), "resolves_to", costResolve, confFact)
			case "CNAME":
				b.g.addEdge(key, b.hostNode(host), "resolves_to", costResolve, confFact)
			}
		}
	case "ip":
		for _, d := range a.BoundDomains {
			host := normDomain(d)
			if host == "" {
				continue
			}
			b.g.addEdge(b.hostNode(host), key, "resolves_to", costResolve, confFact)
		}
	case "service":
		host, _ := assetHost(a)
		if host == "" {
			return
		}
		b.g.addEdge(b.hostNodeFor(host, a.RootDomain), key, "contains", costHostToService, confFact)
	case "endpoint":
		host, port := assetHost(a)
		if host == "" {
			return
		}
		b.g.addEdge(b.hostNodeFor(host, a.RootDomain), key, "contains", costHostToEndpoint, confFact)
		for _, svc := range b.serviceByHost[host] {
			b.g.addEdge(svc, key, "contains", costServiceToEndpt, confFact)
			_ = port
		}
	case "app":
		// Apps have no network-reachability fact; they remain impact-only nodes.
	}
}

func (b *builder) addFindings(findings []Finding) {
	for _, f := range findings {
		if excluded, reason := findingExcluded(f); excluded {
			b.excluded = append(b.excluded, Exclusion{FindingID: f.ID, Name: f.Name, Reason: reason})
			continue
		}
		var assetKeys []string
		for _, id := range f.AssetIDs {
			if k := b.assetNodes[id]; k != "" {
				assetKeys = append(assetKeys, k)
			}
		}
		if len(assetKeys) == 0 {
			b.excluded = append(b.excluded, Exclusion{FindingID: f.ID, Name: f.Name,
				Reason: "no live asset is linked to this finding, so no edge can be grounded"})
			continue
		}
		fkey := "f:" + strconv.FormatInt(f.ID, 10)
		label := "#" + strconv.FormatInt(f.ID, 10)
		if strings.TrimSpace(f.Name) != "" {
			label += " " + truncate(strings.TrimSpace(f.Name), 120)
		}
		verified := findingVerified(f)
		fstate := StateHypothesized
		if verified {
			fstate = StateValidated
		} else if strings.EqualFold(strings.TrimSpace(f.Verification), "blocked") {
			fstate = StateBlocked
		}
		if b.g.addNode(&graphNode{key: fkey, kind: KindFinding, label: label, findingID: f.ID,
			state: fstate, source: "findings"}) == nil {
			continue
		}
		b.findingByID[f.ID] = f
		b.findingAssets[f.ID] = assetKeys
		for _, ak := range assetKeys {
			n := b.g.node(ak)
			if n == nil {
				continue
			}
			n.findings = append(n.findings, f.ID)
			b.g.addEdge(ak, fkey, "compromised_by", 0, confFact)
			if verified {
				n.verifiedFindings = append(n.verifiedFindings, f.ID)
				if n.impact < impactCompromise {
					n.impact = impactCompromise
				}
				n.signals = appendUnique(n.signals, "verified finding #"+strconv.FormatInt(f.ID, 10))
			} else {
				if n.impact < impactHypothesis {
					n.impact = impactHypothesis
				}
				n.signals = appendUnique(n.signals, "unverified finding #"+strconv.FormatInt(f.ID, 10)+" (hypothesis)")
			}
		}
	}
}

func (b *builder) addCredentials(creds []Credential) {
	for _, c := range creds {
		domain := normDomain(c.Domain)
		if domain == "" {
			continue
		}
		host := b.hostNode(domain)
		if host == "" {
			continue
		}
		key := "c:" + strconv.FormatInt(c.ID, 10)
		label := "credential for " + domain
		if strings.TrimSpace(c.Username) != "" {
			label += " (" + truncate(strings.TrimSpace(c.Username), 80) + ")"
		}
		if b.g.addNode(&graphNode{key: key, kind: KindCredential, label: label, impact: impactCredential,
			signals: []string{"stored credential", "domain " + domain},
			state:   StateValidated, source: "task_credentials"}) == nil {
			continue
		}
		b.g.addEdge(host, key, "stores_credential", costCredential, confCredential)
		// The account behind a stored credential is a first-class identity. It is
		// joined to the credential only; no authentication target is inferred.
		if user := strings.TrimSpace(c.Username); user != "" {
			ikey := "u:" + domain + "/" + truncate(user, 120)
			b.g.addNode(&graphNode{key: ikey, kind: KindIdentity, label: user + "@" + domain,
				signals: []string{"account from stored credential"},
				state:   StateValidated, source: "task_credentials",
				attributes: map[string]any{"username": user, "domain": domain}})
			b.g.addTypedEdge(key, ikey, string(RelAssociatedWith), 0.1, confCredential,
				StateValidated, "task_credentials", []EvidenceRef{{Kind: "credential", Ref: key, Note: "secret never loaded"}})
		}
	}
}

// deriveBoundaries turns the recorded network segment of each asset into a
// boundary entity. The edge points from the asset into the boundary only, so
// co-membership is visible in the typed graph but can never be traversed as
// lateral access — reachability still requires recorded evidence.
func (b *builder) deriveBoundaries() {
	ids := make([]int64, 0, len(b.assetNodes))
	for id := range b.assetNodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	seen := map[string]bool{}
	for _, id := range ids {
		a, ok := b.assets[id]
		if !ok {
			continue
		}
		seg := strings.TrimSpace(a.Segment)
		key := b.assetNodes[id]
		if seg == "" || key == "" {
			continue
		}
		bkey := "b:" + seg
		if !seen[bkey] {
			seen[bkey] = true
			b.g.addNode(&graphNode{key: bkey, kind: KindBoundary, label: "segment " + seg,
				signals: []string{"recorded network segment"}, state: StateValidated, source: "assets",
				attributes: map[string]any{"segment": seg}})
		}
		b.g.addTypedEdge(key, bkey, string(RelWithinBoundary), costSegment, confFact,
			StateValidated, "assets", []EvidenceRef{{Kind: "asset", Ref: "asset:" + strconv.FormatInt(id, 10), AssetID: id,
				Note: "assets.c_segment"}})
	}
}

func (b *builder) rootNode(domain string) string {
	domain = normDomain(domain)
	if domain == "" {
		return ""
	}
	if k := b.rootNodes[domain]; k != "" {
		return k
	}
	if k := b.g.node("r:" + domain); k == nil {
		b.g.addNode(&graphNode{key: "r:" + domain, kind: KindRootDomain, label: domain})
	}
	b.rootNodes[domain] = "r:" + domain
	return "r:" + domain
}

func (b *builder) hostNode(host string) string {
	host = normDomain(host)
	if host == "" {
		return ""
	}
	if k := b.domainNodes[host]; k != "" {
		return k
	}
	if k := b.ipNodes[host]; k != "" {
		return k
	}
	key := "h:" + host
	if b.g.node(key) == nil {
		b.g.addNode(&graphNode{key: key, kind: KindHost, label: host})
	}
	return key
}

// hostNodeFor prefers an existing asset host, then a synthetic host. When the
// asset names a root domain but no host row exists, the root is connected to the
// synthetic host so the host is not reported as a second, unrelated entry point.
func (b *builder) hostNodeFor(host, rootDomain string) string {
	if k := b.hostNode(host); k != "" {
		if strings.HasPrefix(k, "h:") && normDomain(rootDomain) != "" {
			b.g.addEdge(b.rootNode(rootDomain), k, "contains", costRootToHost, confFact)
		}
		return k
	}
	return ""
}

func (b *builder) ipNode(ip string) string {
	ip = normDomain(ip)
	if ip == "" {
		return ""
	}
	if k := b.ipNodes[ip]; k != "" {
		return k
	}
	key := "i:" + ip
	if b.g.node(key) == nil {
		b.g.addNode(&graphNode{key: key, kind: KindIP, label: ip})
	}
	b.ipNodes[ip] = key
	return key
}

func findingExcluded(f Finding) (bool, string) {
	switch strings.ToLower(strings.TrimSpace(f.Verification)) {
	case "false_positive":
		return true, "verification marked this finding a false positive"
	}
	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case "false_positive":
		return true, "disposition is false_positive"
	case "duplicate":
		return true, "disposition is duplicate"
	case "ignored":
		return true, "disposition is ignored"
	}
	if strings.EqualFold(strings.TrimSpace(f.Retest), "fixed") {
		return true, "the latest completed retest reports the finding fixed"
	}
	return false, ""
}

func findingVerified(f Finding) bool {
	if strings.EqualFold(strings.TrimSpace(f.Retest), "reproduced") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(f.Verification), "verified")
}

func findingConfidence(f Finding) float64 {
	if strings.EqualFold(strings.TrimSpace(f.Retest), "reproduced") {
		return confRetestRepro
	}
	switch strings.ToLower(strings.TrimSpace(f.Verification)) {
	case "verified":
		return confVerifiedFinding
	case "blocked":
		return confBlocked
	case "not_assessed":
		return confNotAssessed
	default:
		return confUnverified
	}
}

func assetLabel(a Asset) string {
	switch a.Type {
	case "app":
		if strings.TrimSpace(a.AppName) != "" {
			return a.AppName
		}
	case "service", "endpoint":
		label := strings.TrimSpace(a.URL)
		if label == "" {
			label = strings.TrimSpace(a.Domain)
		}
		if a.Type == "endpoint" && strings.TrimSpace(a.Method) != "" {
			return strings.ToUpper(strings.TrimSpace(a.Method)) + " " + label
		}
		return label
	}
	if d := strings.TrimSpace(a.Domain); d != "" {
		return d
	}
	if ip := strings.TrimSpace(a.IP); ip != "" {
		return ip
	}
	if u := strings.TrimSpace(a.URL); u != "" {
		return u
	}
	return "asset " + strconv.FormatInt(a.ID, 10)
}

func impactOf(a Asset) (float64, []string) {
	var signals []string
	impact := 0.0
	svc := strings.ToLower(strings.TrimSpace(a.ServiceName))
	if isDatabaseService(svc) || isDatabasePort(a.Port) {
		impact = math.Max(impact, impactDatabase)
		signals = appendUnique(signals, "database/cache service")
	}
	if a.HasAuth {
		impact = math.Max(impact, impactAuthService)
		signals = appendUnique(signals, "stored authentication material")
	}
	if a.Type == "endpoint" {
		if a.ParamCount > 0 {
			impact = math.Max(impact, impactEndpointParams)
			signals = appendUnique(signals, "input-carrying endpoint")
		}
		if isMutating(a.Method) {
			impact = math.Max(impact, impactMutatingEndpoint)
			signals = appendUnique(signals, "state-changing endpoint")
		}
	}
	if a.Type == "app" {
		impact = math.Max(impact, impactApp)
		signals = appendUnique(signals, "mobile/desktop application")
	}
	return impact, signals
}

func isDatabaseService(s string) bool {
	switch s {
	case "mysql", "mariadb", "postgres", "postgresql", "mongodb", "mssql", "sqlserver",
		"oracle", "redis", "memcached", "elasticsearch", "cassandra", "couchdb",
		"clickhouse", "neo4j":
		return true
	}
	return false
}

func isDatabasePort(p int) bool {
	switch p {
	case 3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211, 9042, 5984, 8123, 7474:
		return true
	}
	return false
}

func isMutating(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func assetHost(a Asset) (string, int) {
	host := normDomain(a.Domain)
	port := a.Port
	if host == "" && strings.TrimSpace(a.URL) != "" {
		h, p := hostPort(a.URL)
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = normDomain(a.IP)
	}
	return host, port
}

func hostPort(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		if !strings.Contains(raw, "://") {
			u, err = url.Parse("http://" + raw)
		}
		if err != nil || u.Host == "" {
			return "", 0
		}
	}
	host := normDomain(u.Hostname())
	port := 0
	if ps := u.Port(); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil {
			port = n
		}
	}
	return host, port
}

func normDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	return s
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func (b *builder) finish(taskID int64, assetCount, findingCount, credCount int) *Result {
	res := &Result{Truncated: b.g.truncated, Excluded: b.excluded}
	res.Summary.TaskID = taskID
	res.Summary.Assets = assetCount
	res.Summary.Findings = findingCount
	res.Summary.Credentials = credCount
	res.Summary.Nodes = len(b.g.nodes)
	res.Summary.Edges = len(b.g.edges)

	entries := b.entryPoints()
	res.EntryPoints = entries
	res.Summary.EntryPoints = len(entries)

	targets := b.targets()
	analyzed := b.analyze(entries, targets)
	res.Paths = analyzed.paths
	res.ImpactAssets = analyzed.impacts
	res.RankedFindings = analyzed.ranked
	res.Hypotheses = analyzed.hypotheses
	res.Truncated = b.g.truncated
	res.Summary.Paths = len(res.Paths)
	res.Summary.Hypotheses = len(res.Hypotheses)
	res.Summary.CompromisedAssets = analyzed.compromisedAssets
	res.Summary.VerifiedFindings = analyzed.verifiedFindings
	res.Summary.UnverifiedFindings = analyzed.unverifiedFindings
	res.Summary.ExcludedFindings = len(res.Excluded)

	res.Entities, res.Relationships, res.GraphDigest = b.typedSnapshot()
	if b.g.truncated {
		res.Notes = append(res.Notes, "the graph hit a size limit; only the recorded subset was analyzed")
	}
	res.Notes = append(res.Notes, b.notes...)
	if len(res.Excluded) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d finding(s) were excluded; see excluded for the reason of each", len(res.Excluded)))
	}
	if res.Summary.Hypotheses > 0 {
		res.Notes = append(res.Notes, "hypothesis paths rely on unverified findings and never mean a confirmed compromise")
	}
	if len(res.EntryPoints) == 0 {
		res.Notes = append(res.Notes, "no exposed entry asset was found; only findings attached to an app/isolated asset can be analyzed")
	}
	return res
}

func (b *builder) entryPoints() []Step {
	incoming := map[string]bool{}
	for _, e := range b.g.edges {
		incoming[e.to] = true
	}
	var out []Step
	for _, key := range b.g.order {
		n := b.g.node(key)
		if n == nil || n.kind == KindFinding || n.kind == KindCredential || n.kind == KindApp ||
			n.kind == KindBoundary || n.kind == KindControl {
			continue
		}
		// A derived account is never an exposed entry; an ingested identity may be
		// only when its own attributes carry an explicit exposure observation.
		if n.kind == KindIdentity && !n.extra {
			continue
		}
		if inactiveState(n.state) {
			continue
		}
		// An ingested node is never declared externally exposed without an
		// explicit exposure observation.
		if n.extra && !n.exposed {
			continue
		}
		if incoming[key] {
			continue
		}
		out = append(out, Step{Key: key, Kind: n.kind, Label: n.label, AssetID: n.assetID})
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := kindRank(out[i].Kind), kindRank(out[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > b.g.limits.MaxEntries {
		out = out[:b.g.limits.MaxEntries]
		b.g.truncated = true
	}
	return out
}

func (b *builder) targets() []string {
	var keys []string
	for _, key := range b.g.order {
		n := b.g.node(key)
		if n == nil || n.impact <= 0 {
			continue
		}
		if n.kind == KindFinding || inactiveState(n.state) {
			continue
		}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ni, nj := b.g.node(keys[i]), b.g.node(keys[j])
		if ni.impact != nj.impact {
			return ni.impact > nj.impact
		}
		return keys[i] < keys[j]
	})
	if len(keys) > b.g.limits.MaxImpacts {
		keys = keys[:b.g.limits.MaxImpacts]
		b.g.truncated = true
	}
	return keys
}

func kindRank(k Kind) int {
	switch k {
	case KindRootDomain:
		return 0
	case KindSubdomain:
		return 1
	case KindIP:
		return 2
	case KindHost:
		return 3
	case KindService:
		return 4
	case KindEndpoint:
		return 5
	case KindBoundary, KindControl:
		return 6
	case KindIdentity, KindGroup:
		return 7
	case KindIAMRole, KindPermission, KindTrust, KindCloudResource:
		return 8
	}
	return 9
}
