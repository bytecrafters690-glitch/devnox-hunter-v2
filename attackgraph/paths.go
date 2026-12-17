package attackgraph

import (
	"container/heap"
	"fmt"
	"sort"
	"strings"
)

// edgeRef is one hop of a reconstructed path.
type edgeRef struct {
	from string
	edge int
}

type pqItem struct {
	cost float64
	key  string
}

type priorityQueue []pqItem

func (p priorityQueue) Len() int { return len(p) }
func (p priorityQueue) Less(i, j int) bool {
	if p[i].cost != p[j].cost {
		return p[i].cost < p[j].cost
	}
	return p[i].key < p[j].key
}
func (p priorityQueue) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p *priorityQueue) Push(x any)   { *p = append(*p, x.(pqItem)) }
func (p *priorityQueue) Pop() any {
	old := *p
	n := len(old)
	item := old[n-1]
	*p = old[:n-1]
	return item
}

// shortest runs Dijkstra from one entry. banned holds global edge indexes the
// caller refuses (used to enumerate bounded alternatives).
func (g *graph) shortest(from string, banned map[int]bool) (map[string]float64, map[string]edgeRef) {
	dist := map[string]float64{from: 0}
	prev := map[string]edgeRef{}
	done := map[string]bool{}
	q := &priorityQueue{{cost: 0, key: from}}
	heap.Init(q)
	for q.Len() > 0 {
		it := heap.Pop(q).(pqItem)
		if done[it.key] {
			continue
		}
		if d, ok := dist[it.key]; !ok || it.cost > d+1e-9 {
			continue
		}
		done[it.key] = true
		for _, idx := range g.adj[it.key] {
			if banned[idx] {
				continue
			}
			e := g.edges[idx]
			nd := it.cost + e.cost
			if cur, ok := dist[e.to]; !ok || nd < cur-1e-9 {
				dist[e.to] = nd
				prev[e.to] = edgeRef{from: it.key, edge: idx}
				heap.Push(q, pqItem{cost: nd, key: e.to})
			}
		}
	}
	return dist, prev
}

// rebuild walks predecessors from target back to entry.
func (g *graph) rebuild(entry, target string, dist map[string]float64, prev map[string]edgeRef, maxHops int) ([]string, []int, bool) {
	if entry == target {
		return []string{entry}, nil, true
	}
	if _, ok := dist[target]; !ok {
		return nil, nil, false
	}
	nodes := []string{target}
	edges := []int{}
	cur := target
	for cur != entry {
		ref, ok := prev[cur]
		if !ok {
			return nil, nil, false
		}
		edges = append(edges, ref.edge)
		nodes = append(nodes, ref.from)
		cur = ref.from
		if len(nodes) > maxHops {
			return nil, nil, false
		}
	}
	for i, j := 0, len(nodes)-1; i < j; i, j = i+1, j-1 {
		nodes[i], nodes[j] = nodes[j], nodes[i]
	}
	for i, j := 0, len(edges)-1; i < j; i, j = i+1, j-1 {
		edges[i], edges[j] = edges[j], edges[i]
	}
	return nodes, edges, true
}

type candidate struct {
	entry       string
	target      string
	nodes       []string
	edges       []int
	cost        float64
	confidence  float64
	impact      float64
	score       float64
	compromised bool
	hypothesis  bool
	findings    []int64
	verified    []int64
	alternative bool
}

func (c *candidate) sequence() string {
	return c.entry + "\x00" + c.target + "\x00" + strings.Join(c.nodes, "\x00")
}

type analysis struct {
	paths              []Path
	impacts            []ImpactAsset
	ranked             []FindingRank
	hypotheses         []FindingRank
	compromisedAssets  int
	verifiedFindings   int
	unverifiedFindings int
}

func (b *builder) analyze(entries []Step, targets []string) analysis {
	g := b.g
	out := analysis{}

	// Reachability is tracked separately from attack paths: an impact asset can be
	// reachable without any finding, and that is never reported as compromise.
	bestByTarget := map[string]*candidate{}
	var candidates []*candidate

	for _, entry := range entries {
		dist, prev := g.shortest(entry.Key, nil)
		for _, target := range targets {
			nodes, edgeIdx, ok := g.rebuild(entry.Key, target, dist, prev, g.limits.MaxHops)
			if !ok {
				continue
			}
			c := b.newCandidate(entry.Key, target, nodes, edgeIdx)
			candidates = append(candidates, c)
			cur := bestByTarget[target]
			if cur == nil || betterCandidate(c, cur) {
				bestByTarget[target] = c
			}
		}
	}

	// Only routes that use recorded findings are attack paths. Pure reachability
	// is reported on ImpactAsset (Reachable=true, Compromised=false) instead.
	var pathCands []*candidate
	for _, c := range candidates {
		if len(c.findings) > 0 {
			pathCands = append(pathCands, c)
		}
	}
	sortCandidates(pathCands)

	selected := make([]*candidate, 0, g.limits.MaxPaths)
	seen := map[string]bool{}
	for _, c := range pathCands {
		if len(selected) >= g.limits.MaxPaths {
			g.truncated = true
			break
		}
		seq := c.sequence()
		if seen[seq] {
			continue
		}
		seen[seq] = true
		selected = append(selected, c)
	}

	// Bounded alternatives: for the strongest targets, recompute with one edge of
	// the chosen route banned. The first hop (the exposed entry) is kept so an
	// alternative must still be reachable from the same entry.
	altTargets := 0
	altSeen := map[string]bool{}
	for _, c := range selected {
		if altTargets >= g.limits.MaxAlternativeTargets || g.limits.MaxAlternatives <= 1 {
			break
		}
		if altSeen[c.target] {
			continue
		}
		altSeen[c.target] = true
		altTargets++
		found := 0
		for i, banIdx := range c.edges {
			if i == 0 {
				continue // the exposed-entry hop is shared by every alternative
			}
			dist, prev := g.shortest(c.entry, map[int]bool{banIdx: true})
			nodes, edgeIdx, ok := g.rebuild(c.entry, c.target, dist, prev, g.limits.MaxHops)
			if !ok {
				continue
			}
			alt := b.newCandidate(c.entry, c.target, nodes, edgeIdx)
			if len(alt.findings) == 0 || seen[alt.sequence()] {
				continue
			}
			alt.alternative = true
			seen[alt.sequence()] = true
			selected = append(selected, alt)
			found++
			if found >= g.limits.MaxAlternatives-1 {
				break
			}
		}
	}

	sortCandidates(selected)
	// Alternatives stay after the primary path of the same target.
	sort.SliceStable(selected, func(i, j int) bool {
		if selected[i].compromised != selected[j].compromised {
			return selected[i].compromised
		}
		if selected[i].alternative != selected[j].alternative {
			return !selected[i].alternative
		}
		if selected[i].score != selected[j].score {
			return selected[i].score > selected[j].score
		}
		if selected[i].cost != selected[j].cost {
			return selected[i].cost < selected[j].cost
		}
		if selected[i].target != selected[j].target {
			return selected[i].target < selected[j].target
		}
		return selected[i].entry < selected[j].entry
	})

	out.paths = make([]Path, 0, len(selected))
	pathIndex := map[string]int{}
	targetPath := map[string]int{}
	for i, c := range selected {
		out.paths = append(out.paths, b.toPath(i+1, c))
		pathIndex[c.sequence()] = i
		if _, ok := targetPath[c.target]; !ok {
			targetPath[c.target] = i
		}
	}

	// Finding ranking over the emitted paths.
	type bestPath struct {
		index int
		score float64
		path  int
	}
	best := map[int64]bestPath{}
	pathCount := map[int64]int{}
	for i, p := range out.paths {
		for _, id := range p.Findings {
			pathCount[id]++
			cur, ok := best[id]
			if !ok || p.Score > cur.score+1e-9 {
				best[id] = bestPath{index: i, score: p.Score, path: i}
			}
		}
	}

	included := make([]Finding, 0, len(b.findingByID))
	for _, f := range b.findingByID {
		included = append(included, f)
	}
	sort.Slice(included, func(i, j int) bool { return included[i].ID < included[j].ID })
	for _, f := range included {
		verified := findingVerified(f)
		if verified {
			out.verifiedFindings++
		} else {
			out.unverifiedFindings++
		}
		key, label := "", ""
		if keys := b.findingAssets[f.ID]; len(keys) > 0 {
			key = keys[0]
			if n := g.node(key); n != nil {
				label = n.label
			}
		}
		rank := FindingRank{
			FindingID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
			Verification: f.Verification, POE: f.POE, AssetKey: key, AssetLabel: label,
			BestPath: -1, Paths: pathCount[f.ID], Impact: b.assetImpact(key),
		}
		if bp, ok := best[f.ID]; ok {
			rank.Score = round2(bp.score)
			rank.BestPath = bp.path
			rank.Why = b.pathWhy(f, label, out.paths[bp.path])
		} else if verified {
			rank.Why = fmt.Sprintf("verified finding on %s; no impact target is reachable from it in the recorded asset graph", labelOr(label, key))
		} else {
			rank.Why = fmt.Sprintf("unverified finding on %s; no attack path reaches an impact target", labelOr(label, key))
		}
		if verified {
			out.ranked = append(out.ranked, rank)
		} else if rank.Paths > 0 {
			out.hypotheses = append(out.hypotheses, rank)
		}
	}

	sort.SliceStable(out.ranked, func(i, j int) bool {
		a, bb := out.ranked[i], out.ranked[j]
		if a.Score != bb.Score {
			return a.Score > bb.Score
		}
		if a.Impact != bb.Impact {
			return a.Impact > bb.Impact
		}
		return a.FindingID < bb.FindingID
	})
	sort.SliceStable(out.hypotheses, func(i, j int) bool {
		a, bb := out.hypotheses[i], out.hypotheses[j]
		if a.Score != bb.Score {
			return a.Score > bb.Score
		}
		return a.FindingID < bb.FindingID
	})
	if len(out.ranked) > g.limits.TopFindings {
		out.ranked = out.ranked[:g.limits.TopFindings]
	}
	if len(out.hypotheses) > g.limits.TopFindings {
		out.hypotheses = out.hypotheses[:g.limits.TopFindings]
	}

	// Impact assets with the best observed route and whether it is compromise.
	compromised := map[string]bool{}
	hypothesis := map[string]bool{}
	reachable := map[string]bool{}
	bestCost := map[string]float64{}
	bestConf := map[string]float64{}
	for _, c := range candidates {
		reachable[c.target] = true
		if c.compromised {
			compromised[c.target] = true
		} else if c.hypothesis {
			hypothesis[c.target] = true
		}
		if _, ok := bestCost[c.target]; !ok || c.cost < bestCost[c.target] {
			bestCost[c.target] = c.cost
			bestConf[c.target] = c.confidence
		}
	}
	for _, key := range targets {
		n := g.node(key)
		if n == nil {
			continue
		}
		ia := ImpactAsset{
			Key: key, Kind: n.kind, Label: n.label, AssetID: n.assetID,
			Impact: round2(n.impact), Signals: n.signals,
			Reachable: reachable[key], Compromised: compromised[key],
			Hypothesis: hypothesis[key] && !compromised[key],
			BestCost:   round3(bestCost[key]), BestConfidence: round2(bestConf[key]),
			PathIndex: -1,
		}
		if c := bestByTarget[key]; c != nil {
			ia.FindingIDs = append([]int64(nil), c.findings...)
		}
		if idx, ok := targetPath[key]; ok {
			ia.PathIndex = idx
		}
		out.impacts = append(out.impacts, ia)
	}

	for _, key := range g.order {
		if n := g.node(key); n != nil && len(n.verifiedFindings) > 0 {
			out.compromisedAssets++
		}
	}
	return out
}

func betterCandidate(a, b *candidate) bool {
	if a.compromised != b.compromised {
		return a.compromised
	}
	if a.hypothesis != b.hypothesis {
		return a.hypothesis
	}
	if a.score != b.score {
		return a.score > b.score
	}
	if a.cost != b.cost {
		return a.cost < b.cost
	}
	return a.sequence() < b.sequence()
}

func sortCandidates(list []*candidate) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.compromised != b.compromised {
			return a.compromised
		}
		if a.score != b.score {
			return a.score > b.score
		}
		if a.cost != b.cost {
			return a.cost < b.cost
		}
		if a.target != b.target {
			return a.target < b.target
		}
		return a.entry < b.entry
	})
}

func (b *builder) newCandidate(entry, target string, nodes []string, edgeIdx []int) *candidate {
	g := b.g
	c := &candidate{entry: entry, target: target, nodes: nodes, edges: edgeIdx}
	c.cost = 0
	conf := 1.0
	for _, idx := range edgeIdx {
		e := g.edges[idx]
		c.cost += e.cost
		if e.confidence < conf {
			conf = e.confidence
		}
	}
	targetNode := g.node(target)
	if targetNode != nil {
		c.impact = targetNode.impact
	}
	var findings []int64
	var verified []int64
	for _, key := range nodes {
		n := g.node(key)
		if n == nil {
			continue
		}
		findings = append(findings, n.findings...)
		verified = append(verified, n.verifiedFindings...)
	}
	c.findings = uniqueSorted(findings)
	c.verified = uniqueSorted(verified)
	c.compromised = len(c.verified) > 0
	c.hypothesis = !c.compromised && len(c.findings) > 0
	if c.compromised {
		best := 0.0
		for _, id := range c.verified {
			if f, ok := b.findingByID[id]; ok {
				if cf := findingConfidence(f); cf > best {
					best = cf
				}
			}
		}
		if best < conf {
			conf = best
		}
	} else if c.hypothesis {
		worst := 1.0
		for _, id := range c.findings {
			if f, ok := b.findingByID[id]; ok {
				if cf := findingConfidence(f); cf < worst {
					worst = cf
				}
			}
		}
		if worst < conf {
			conf = worst
		}
	}
	c.confidence = conf
	c.score = c.impact * conf / (c.cost + 0.5)
	return c
}

func (b *builder) toPath(rank int, c *candidate) Path {
	g := b.g
	p := Path{
		Rank: rank, Entry: c.entry, Target: c.target,
		Cost: round3(c.cost), Confidence: round2(c.confidence),
		Impact: round2(c.impact), Score: round2(c.score),
		Compromised: c.compromised, Hypothesis: c.hypothesis, Alternative: c.alternative,
		Hops: len(c.nodes), Findings: c.findings, VerifiedFindings: c.verified,
	}
	if n := g.node(c.entry); n != nil {
		p.EntryLabel = n.label
	}
	if n := g.node(c.target); n != nil {
		p.TargetLabel = n.label
	}
	p.Steps = make([]Step, 0, len(c.nodes))
	for i, key := range c.nodes {
		n := g.node(key)
		if n == nil {
			continue
		}
		st := Step{Key: key, Kind: n.kind, Label: n.label, AssetID: n.assetID, FindingIDs: append([]int64(nil), n.findings...)}
		if i == 0 {
			st.Via = "entry"
		} else {
			idx := c.edges[i-1]
			e := g.edges[idx]
			st.Via = e.rel
			st.Cost = round3(e.cost)
		}
		p.Steps = append(p.Steps, st)
	}
	return p
}

func (b *builder) assetImpact(key string) float64 {
	if n := b.g.node(key); n != nil {
		return round2(n.impact)
	}
	return 0
}

func (b *builder) pathWhy(f Finding, label string, path Path) string {
	label = labelOr(label, "")
	if findingVerified(f) {
		return fmt.Sprintf("verified finding on %s; path #%d reaches %s (contextual score %.2f, confidence %.2f, cost %.2f)",
			label, path.Rank, path.TargetLabel, path.Score, path.Confidence, path.Cost)
	}
	return fmt.Sprintf("unverified hypothesis on %s; path #%d relies on it but does not prove a compromise", label, path.Rank)
}

func labelOr(label, fallback string) string {
	if strings.TrimSpace(label) != "" {
		return label
	}
	return fallback
}

func uniqueSorted(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := ids[:1]
	for _, id := range ids[1:] {
		if id != out[len(out)-1] {
			out = append(out, id)
		}
	}
	return out
}
