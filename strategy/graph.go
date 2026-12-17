package strategy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The relationship graph is a derived view over the same recorded material as
// the intelligence profile. It deliberately reuses the existing asset/finding
// rows instead of introducing a second graph store. Confirmed edges come from
// stored records or verified findings; inferred edges are labelled and must not
// be read as an attack path.

// Relation names.
const (
	RelDomainSubdomain = "domain_subdomain"
	RelDomainApp       = "domain_app"
	RelAppAPI          = "app_api"
	RelAppEndpoint     = "app_endpoint"
	RelAppTechnology   = "app_technology"
	RelHostService     = "host_service"
	RelServiceVersion  = "service_version"
	RelAppAuth         = "app_auth"
	RelAssetFinding    = "asset_finding"
	RelFindingEvidence = "finding_evidence"
	RelTestResult      = "test_result"
)

// GraphNode is one addressable entity.
type GraphNode struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Confirmed bool   `json:"confirmed"`
}

// GraphEdge is one relationship. Confirmed is false for anything derived from a
// weak source (unverified finding, agent signal, unfinished run).
type GraphEdge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Relation  string `json:"relation"`
	Confirmed bool   `json:"confirmed"`
	Source    string `json:"source,omitempty"`
}

// Graph is the derived relationship view.
type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

var versionRE = regexp.MustCompile(`(?i)\b(\d+\.\d+(?:\.\d+)?)\b`)

func extractVersion(s string) string {
	m := versionRE.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if out == "" {
		out = "unknown"
	}
	return out
}

type graphBuilder struct {
	nodes map[string]GraphNode
	edges map[string]GraphEdge
}

func newGraphBuilder() *graphBuilder {
	return &graphBuilder{nodes: map[string]GraphNode{}, edges: map[string]GraphEdge{}}
}

func (g *graphBuilder) node(id, kind, label string, confirmed bool) {
	if id == "" {
		return
	}
	if _, ok := g.nodes[id]; !ok {
		g.nodes[id] = GraphNode{ID: id, Kind: kind, Label: label, Confirmed: confirmed}
		return
	}
	if confirmed {
		n := g.nodes[id]
		n.Confirmed = true
		g.nodes[id] = n
	}
}

func (g *graphBuilder) edge(from, to, rel string, confirmed bool, source string) {
	if from == "" || to == "" || from == to {
		return
	}
	k := from + "|" + to + "|" + rel
	if cur, ok := g.edges[k]; ok {
		if confirmed && !cur.Confirmed {
			cur.Confirmed = true
			g.edges[k] = cur
		}
		return
	}
	g.edges[k] = GraphEdge{From: from, To: to, Relation: rel, Confirmed: confirmed, Source: source}
}

// BuildGraph derives nodes and relationships from the same input as the profile.
func BuildGraph(in Input, intel Intelligence) Graph {
	g := newGraphBuilder()
	confirmedFinding := map[int64]bool{}
	for _, f := range intel.Findings {
		confirmedFinding[f.ID] = f.Confirmed
	}

	byDomain := map[string]AssetInput{}
	for _, a := range in.Assets {
		if a.Domain != "" {
			byDomain[strings.ToLower(a.Domain)] = a
		}
	}

	for _, a := range in.Assets {
		assetID := fmt.Sprintf("asset:%d", a.ID)
		label := firstNonEmpty(a.Domain, a.IP, a.URL, fmt.Sprintf("asset %d", a.ID))
		kind := strings.TrimSpace(a.Type)
		if kind == "" || kind == "endpoint" || kind == "service" {
			kind = "app"
		}
		g.node(assetID, kind, label, true)
		if strings.EqualFold(a.Type, "subdomain") && a.Domain != "" && a.RootDomain != "" &&
			!strings.EqualFold(a.Domain, a.RootDomain) {
			parent := "domain:" + slug(a.RootDomain)
			g.node(parent, "root_domain", a.RootDomain, true)
			g.edge(parent, assetID, RelDomainSubdomain, true, fmt.Sprintf("asset:%d", a.ID))
		}
		for _, t := range a.Technologies {
			id := "tech:" + slug(t)
			g.node(id, "technology", t, true)
			g.edge(assetID, id, RelAppTechnology, true, fmt.Sprintf("asset:%d", a.ID))
		}
		for _, x := range a.Auth {
			id := "auth:" + slug(x)
			g.node(id, "auth", x, true)
			g.edge(assetID, id, RelAppAuth, true, fmt.Sprintf("asset:%d", a.ID))
		}
		if a.ServiceName != "" || a.ServiceType != "" {
			name := firstNonEmpty(a.ServiceName, a.ServiceType)
			svc := "service:" + slug(name)
			g.node(svc, "service", name, true)
			g.edge(assetID, svc, RelHostService, true, fmt.Sprintf("asset:%d", a.ID))
			if v := extractVersion(a.ServiceName); v != "" {
				ver := "version:" + slug(name) + ":" + v
				g.node(ver, "version", v, true)
				g.edge(svc, ver, RelServiceVersion, true, fmt.Sprintf("asset:%d", a.ID))
			}
		}
		if a.URL != "" {
			ep := "endpoint:" + slug(a.URL)
			g.node(ep, "endpoint", a.URL, true)
			rel := RelAppEndpoint
			if strings.Contains(strings.ToLower(a.URL), "/api") {
				rel = RelAppAPI
			}
			g.edge(assetID, ep, rel, true, fmt.Sprintf("asset:%d", a.ID))
		}
		if host := hostOfURL(a.URL); host != "" {
			if parent, ok := byDomain[strings.ToLower(host)]; ok {
				parentID := fmt.Sprintf("asset:%d", parent.ID)
				if parentID != assetID {
					g.edge(parentID, assetID, RelDomainApp, true, fmt.Sprintf("asset:%d", a.ID))
				}
			}
		}
	}

	for _, f := range intel.Findings {
		fid := fmt.Sprintf("finding:%d", f.ID)
		label := firstNonEmpty(f.Name, f.VulnClass, fmt.Sprintf("finding %d", f.ID))
		g.node(fid, "finding", label, f.Confirmed)
		for _, aid := range f.AssetIDs {
			assetID := fmt.Sprintf("asset:%d", aid)
			if _, ok := g.nodes[assetID]; !ok {
				g.node(assetID, "asset", fmt.Sprintf("asset %d", aid), false)
			}
			g.edge(assetID, fid, RelAssetFinding, f.Confirmed, fmt.Sprintf("finding:%d", f.ID))
		}
		if f.HasEvidence {
			ev := fmt.Sprintf("evidence:%d", f.ID)
			g.node(ev, "evidence", fmt.Sprintf("evidence for finding %d", f.ID), true)
			g.edge(fid, ev, RelFindingEvidence, true, fmt.Sprintf("finding:%d", f.ID))
		}
	}

	for _, r := range in.Runs {
		test := fmt.Sprintf("test:%d", r.ID)
		g.node(test, "test", fmt.Sprintf("%s/%s", r.ToolID, r.Operation), true)
		target := "target:" + slug(firstNonEmpty(r.Target, in.Target))
		if r.Target == "" && in.Target == "" {
			continue
		}
		g.node(target, "target", firstNonEmpty(r.Target, in.Target), true)
		done := r.Status == "completed"
		g.edge(test, target, RelTestResult, done, fmt.Sprintf("run:%d (%s)", r.ID, r.Status))
	}

	out := Graph{Nodes: make([]GraphNode, 0, len(g.nodes)), Edges: make([]GraphEdge, 0, len(g.edges))}
	for _, n := range g.nodes {
		out.Nodes = append(out.Nodes, n)
	}
	for _, e := range g.edges {
		out.Edges = append(out.Edges, e)
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	sort.Slice(out.Edges, func(i, j int) bool {
		if out.Edges[i].From != out.Edges[j].From {
			return out.Edges[i].From < out.Edges[j].From
		}
		if out.Edges[i].To != out.Edges[j].To {
			return out.Edges[i].To < out.Edges[j].To
		}
		return out.Edges[i].Relation < out.Edges[j].Relation
	})
	return out
}

func hostOfURL(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
