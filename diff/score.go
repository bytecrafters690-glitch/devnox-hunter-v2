package diff

// Scorer turns two normalized cells into a divergence score. The formula is
// fixed and documented so a score can be audited without re-running:
//
//	score = 0.35*statusDiffers + 0.30*(1-similarity) + 0.15*(1-lengthRatio)
//	      + 0.10*headerDeltaFrac + 0.10*timingAnomaly
//
// Bands (master loop): <0.4 uniform, 0.4-0.7 partial, >0.7 divergent.

import (
	"math"
	"strings"
)

// similarityFloor/ceil bound the token-Jaccard component.
const (
	weightStatus   = 0.35
	weightBody     = 0.30
	weightLength   = 0.15
	weightHeaders  = 0.10
	weightTiming   = 0.10
)

var maxHeaderNames = float64(len(keptHeaderNames))

// ScorePair compares two cells and their (already length-capped) bodies.
// Headers are taken from the kept set; bodies are normalized before scoring.
func ScorePair(a, b Cell, bodyA, bodyB []byte, hdrA, hdrB map[string][]string) PairDiff {
	p := PairDiff{A: a.Identity, B: b.Identity}

	p.StatusDelta = a.Status - b.Status
	if p.StatusDelta < 0 {
		p.StatusDelta = -p.StatusDelta
	}
	if p.StatusDelta > 0 {
		p.Signals = append(p.Signals, "status differs")
	}

	// Length ratio: min/max, 1 when identical sizes, 0 when either is empty.
	if a.Bytes > 0 && b.Bytes > 0 {
		p.LengthRatio = float64(min(a.Bytes, b.Bytes)) / float64(max(a.Bytes, b.Bytes))
	}
	if p.LengthRatio < 0.5 {
		p.Signals = append(p.Signals, "body size diverges")
	}

	na, nb := Normalize(bodyA), Normalize(bodyB)
	p.Similarity = tokenSimilarity(na, nb)
	if p.Similarity < 0.7 {
		p.Signals = append(p.Signals, "normalized body diverges")
	}

	p.HeaderDelta = CompareHeaders(hdrA, hdrB)
	if len(p.HeaderDelta) > 0 {
		p.Signals = append(p.Signals, "headers differ: "+strings.Join(p.HeaderDelta, ","))
	}

	// Timing: ratio of the slower to the faster duration, capped at 10.
	if a.DurationMS > 0 && b.DurationMS > 0 {
		lo, hi := float64(min(a.DurationMS, b.DurationMS)), float64(max(a.DurationMS, b.DurationMS))
		p.TimingRatio = math.Min(hi/lo, 10)
		if p.TimingRatio > 3 {
			p.Signals = append(p.Signals, "timing diverges")
		}
	}

	statusDiffers := 0.0
	if p.StatusDelta > 0 {
		statusDiffers = 1
	}
	headerFrac := float64(len(p.HeaderDelta)) / maxHeaderNames
	timingAnomaly := 0.0
	if p.TimingRatio > 3 {
		timingAnomaly = 1
	}
	p.Score = weightStatus*statusDiffers +
		weightBody*(1-p.Similarity) +
		weightLength*(1-p.LengthRatio) +
		weightHeaders*headerFrac +
		weightTiming*timingAnomaly
	if p.Score > 1 {
		p.Score = 1
	}
	return p
}

// Summarize reduces all pair scores to the run confidence + verdict.
func Summarize(pairs []PairDiff) (float64, string) {
	if len(pairs) == 0 {
		return 0, "uniform"
	}
	max := 0.0
	for _, p := range pairs {
		if p.Score > max {
			max = p.Score
		}
	}
	switch {
	case max > 0.7:
		return max, "divergent"
	case max >= 0.4:
		return max, "partial"
	default:
		return max, "uniform"
	}
}

// tokenSimilarity is a deterministic Jaccard index over whitespace-separated
// tokens of the normalized bodies. Token-set comparison is order-insensitive
// (HTML attribute order, JSON key order) yet still catches real content
// divergence; bodies larger than the cap are already truncated by the runner.
func tokenSimilarity(a, b []byte) float64 {
	ta := tokenSet(a)
	tb := tokenSet(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func tokenSet(b []byte) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(string(b)) {
		if len(f) > 64 {
			f = f[:64]
		}
		out[f] = true
	}
	return out
}
