package ruleset

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// rngStream is a fast SHA-256 counter-mode CSPRNG supporting both
// non-deterministic (crypto/rand-seeded) and deterministic (seed-driven) runs.
type rngStream struct {
	key     [32]byte
	counter uint64
	buf     [32]byte
	pos     int
}

func newRandomStream() (*rngStream, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return newDeterministicStream(seed[:]), nil
}

func newDeterministicStream(seed []byte) *rngStream {
	h := sha256.Sum256(seed)
	return &rngStream{key: h, pos: 32}
}

func (r *rngStream) nextUint64() uint64 {
	if r.pos+8 > len(r.buf) {
		var in [40]byte
		copy(in[:32], r.key[:])
		binary.BigEndian.PutUint64(in[32:], r.counter)
		r.counter++
		r.buf = sha256.Sum256(in[:])
		r.pos = 0
	}
	v := binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8])
	r.pos += 8
	return v
}

// intn returns a uniformly distributed integer in [0, n) using rejection sampling.
func (r *rngStream) intn(n int) int {
	if n <= 1 {
		return 0
	}
	un := uint64(n)
	limit := ^uint64(0) - (^uint64(0) % un)
	for {
		v := r.nextUint64()
		if v < limit {
			return int(v % un)
		}
	}
}

func shuffleWithRNG[T any](rng *rngStream, s []T) {
	for i := len(s) - 1; i > 0; i-- {
		j := rng.intn(i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

type bucket struct {
	runes   []rune
	charCap int
	maxCap  int
	alcs    []int
	amcs    []int
}

type compiledProblem struct {
	length     int
	buckets    []bucket
	alcReq     []int
	amcLim     []int
	alcBuckets [][]int // per ALC: bucket indices belonging to it
}

// Generate creates a cryptographically random password satisfying ruleset and
// avoiding previousPasswords.
func Generate(ruleset Ruleset, previousPasswords []string) (string, error) {
	rng, err := newRandomStream()
	if err != nil {
		return "", err
	}
	return generateWithRNG(ruleset, previousPasswords, rng)
}

// GenerateDeterministic derives a repeatable password from seed satisfying
// ruleset (and avoiding previousPasswords if supplied).
func GenerateDeterministic(ruleset Ruleset, seed []byte, previousPasswords []string) (string, error) {
	rng := newDeterministicStream(seed)
	return generateWithRNG(ruleset, previousPasswords, rng)
}

func generateWithRNG(ruleset Ruleset, previousPasswords []string, rng *rngStream) (string, error) {
	prob, err := compileProblem(ruleset)
	if err != nil {
		return "", err
	}

	const maxAttempts = 5
	for range maxAttempts {
		counts, ok := prob.solveCounts(rng)
		if !ok {
			return "", fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}

		runes := prob.materialize(counts, rng)
		shuffles := min(len(runes), 5)
		if shuffles < 1 {
			shuffles = 1
		}
		for range shuffles {
			shuffleWithRNG(rng, runes)
			s := string(runes)
			if !slices.Contains(previousPasswords, s) {
				return s, nil
			}
		}
	}

	return "", fmt.Errorf("failed to generate a string from the given constraints due to previous passwords")
}

// compileProblem normalizes constraints, removes zero-capped runes, and compresses
// runes sharing identical (ALC, AMC, charCap) signatures into equivalence-class buckets.
func compileProblem(ruleset Ruleset) (*compiledProblem, error) {
	if ruleset.Length < 1 {
		return nil, fmt.Errorf("the length must be >= 1")
	}

	length := ruleset.Length

	// Collect excluded runes from any AMC or SCM with Iterations == 0.
	excluded := make(map[rune]bool)
	for _, amc := range ruleset.AtMostConstraints {
		if amc.Iterations < 0 {
			return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}
		if amc.Iterations == 0 {
			for _, r := range amc.Charset {
				excluded[r] = true
			}
		}
	}
	for _, scm := range ruleset.SameCharMaxConstraints {
		if scm.Iterations < 0 {
			return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}
		if scm.Iterations == 0 {
			for _, r := range scm.Charset {
				excluded[r] = true
			}
		}
	}

	// Deduplicate, filter excluded runes, and sort allowed runes deterministically.
	allowedSeen := make(map[rune]bool, len(ruleset.Charset))
	activeRunes := make([]rune, 0, len(ruleset.Charset))
	for _, r := range ruleset.Charset {
		if excluded[r] || allowedSeen[r] {
			continue
		}
		allowedSeen[r] = true
		activeRunes = append(activeRunes, r)
	}
	slices.Sort(activeRunes)

	if len(activeRunes) == 0 {
		return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
	}

	runeIdx := make(map[rune]int, len(activeRunes))
	for i, r := range activeRunes {
		runeIdx[r] = i
	}

	// Compute per-rune repeat cap from all SameCharMaxConstraints.
	runeCap := make([]int, len(activeRunes))
	for i := range runeCap {
		runeCap[i] = length
	}
	for _, scm := range ruleset.SameCharMaxConstraints {
		if scm.Iterations <= 0 || scm.Iterations >= length {
			continue
		}
		for _, r := range scm.Charset {
			if idx, ok := runeIdx[r]; ok && scm.Iterations < runeCap[idx] {
				runeCap[idx] = scm.Iterations
			}
		}
	}

	totalCap := 0
	for _, c := range runeCap {
		totalCap += c
	}
	if totalCap < length {
		return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
	}

	// Build active ALC memberships.
	var alcReq []int
	runeALCs := make([][]int, len(activeRunes))
	for _, alc := range ruleset.AtLeastConstraints {
		if alc.Iterations <= 0 {
			continue
		}
		if alc.Iterations > length {
			return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}
		seen := make(map[rune]bool)
		alcCap := 0
		aIdx := len(alcReq)
		for _, r := range alc.Charset {
			if seen[r] {
				continue
			}
			seen[r] = true
			if idx, ok := runeIdx[r]; ok {
				runeALCs[idx] = append(runeALCs[idx], aIdx)
				alcCap += runeCap[idx]
			}
		}
		if alcCap < alc.Iterations {
			return nil, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}
		alcReq = append(alcReq, alc.Iterations)
	}

	// Build active AMC memberships (Iterations in 1..length-1).
	var amcLim []int
	runeAMCs := make([][]int, len(activeRunes))
	for _, amc := range ruleset.AtMostConstraints {
		if amc.Iterations <= 0 || amc.Iterations >= length {
			continue
		}
		seen := make(map[rune]bool)
		var members []int
		for _, r := range amc.Charset {
			if seen[r] {
				continue
			}
			seen[r] = true
			if idx, ok := runeIdx[r]; ok {
				members = append(members, idx)
			}
		}
		if len(members) == 0 {
			continue
		}
		bIdx := len(amcLim)
		for _, idx := range members {
			runeAMCs[idx] = append(runeAMCs[idx], bIdx)
		}
		amcLim = append(amcLim, amc.Iterations)
	}

	// Compress runes with identical (ALC, AMC, charCap) signatures into buckets.
	bucketBySig := make(map[string]int)
	var buckets []bucket
	var sb strings.Builder
	for i, r := range activeRunes {
		sb.Reset()
		for _, a := range runeALCs[i] {
			sb.WriteString(strconv.Itoa(a))
			sb.WriteByte(',')
		}
		sb.WriteByte('|')
		for _, b := range runeAMCs[i] {
			sb.WriteString(strconv.Itoa(b))
			sb.WriteByte(',')
		}
		sb.WriteByte('|')
		sb.WriteString(strconv.Itoa(runeCap[i]))
		sig := sb.String()
		if bi, ok := bucketBySig[sig]; ok {
			buckets[bi].runes = append(buckets[bi].runes, r)
		} else {
			bucketBySig[sig] = len(buckets)
			buckets = append(buckets, bucket{
				runes:   []rune{r},
				charCap: runeCap[i],
				alcs:    runeALCs[i],
				amcs:    runeAMCs[i],
			})
		}
	}

	for i := range buckets {
		capVal := len(buckets[i].runes) * buckets[i].charCap
		if capVal > length {
			capVal = length
		}
		buckets[i].maxCap = capVal
	}

	// Order buckets deterministically: most-constrained first for strong DFS pruning.
	sort.Slice(buckets, func(i, j int) bool {
		ci := len(buckets[i].alcs) + len(buckets[i].amcs)
		cj := len(buckets[j].alcs) + len(buckets[j].amcs)
		if ci != cj {
			return ci > cj
		}
		if buckets[i].maxCap != buckets[j].maxCap {
			return buckets[i].maxCap < buckets[j].maxCap
		}
		return buckets[i].runes[0] < buckets[j].runes[0]
	})

	alcBuckets := make([][]int, len(alcReq))
	for bi, b := range buckets {
		for _, a := range b.alcs {
			alcBuckets[a] = append(alcBuckets[a], bi)
		}
	}

	return &compiledProblem{
		length:     length,
		buckets:    buckets,
		alcReq:     alcReq,
		amcLim:     amcLim,
		alcBuckets: alcBuckets,
	}, nil
}

func (p *compiledProblem) solveCounts(rng *rngStream) ([]int, bool) {
	// Fast path: constraint-guided weighted sampling handles almost all rulesets in microseconds.
	for range 6 {
		if counts, ok := p.sampleFast(rng); ok {
			return counts, true
		}
	}
	// Exact fallback: constraint-propagating DFS over compressed buckets guarantees completeness.
	return p.solveExactDFS(rng)
}

func (p *compiledProblem) sampleFast(rng *rngStream) ([]int, bool) {
	k := len(p.buckets)
	counts := make([]int, k)
	remLen := p.length
	alcRem := slices.Clone(p.alcReq)
	amcRem := slices.Clone(p.amcLim)

	avail := func(bi int) int {
		a := p.buckets[bi].maxCap - counts[bi]
		if a > remLen {
			a = remLen
		}
		for _, m := range p.buckets[bi].amcs {
			if amcRem[m] < a {
				a = amcRem[m]
			}
		}
		if a < 0 {
			return 0
		}
		return a
	}

	// Phase A: satisfy all ALCs, always picking the most constrained unsatisfied ALC next.
	for {
		bestA := -1
		bestCap := int(^uint(0) >> 1)
		for a, need := range alcRem {
			if need <= 0 {
				continue
			}
			total := 0
			for _, bi := range p.alcBuckets[a] {
				total += avail(bi)
			}
			if total < need {
				return nil, false
			}
			if total < bestCap {
				bestCap = total
				bestA = a
			}
		}
		if bestA == -1 {
			break
		}

		// Pick a bucket satisfying bestA, weighted by its available capacity.
		pick := rng.intn(bestCap)
		chosen := -1
		acc := 0
		for _, bi := range p.alcBuckets[bestA] {
			av := avail(bi)
			if av == 0 {
				continue
			}
			acc += av
			if pick < acc {
				chosen = bi
				break
			}
		}
		if chosen == -1 {
			return nil, false
		}

		counts[chosen]++
		remLen--
		for _, a := range p.buckets[chosen].alcs {
			if alcRem[a] > 0 {
				alcRem[a]--
			}
		}
		for _, m := range p.buckets[chosen].amcs {
			amcRem[m]--
		}
	}

	// Phase B: fill remaining length weighted by each bucket's available capacity.
	for remLen > 0 {
		total := 0
		for bi := range p.buckets {
			total += avail(bi)
		}
		if total == 0 {
			return nil, false
		}
		pick := rng.intn(total)
		acc := 0
		chosen := -1
		for bi := range p.buckets {
			av := avail(bi)
			if av == 0 {
				continue
			}
			acc += av
			if pick < acc {
				chosen = bi
				break
			}
		}
		if chosen == -1 {
			return nil, false
		}

		counts[chosen]++
		remLen--
		for _, m := range p.buckets[chosen].amcs {
			amcRem[m]--
		}
	}

	return counts, true
}

func (p *compiledProblem) solveExactDFS(rng *rngStream) ([]int, bool) {
	k := len(p.buckets)
	numA := len(p.alcReq)

	// Precompute suffix capacities for tight [lo, hi] propagation.
	suffixCap := make([]int, k+1)
	suffixAlcCap := make([][]int, k+1)
	suffixAlcCap[k] = make([]int, numA)
	for i := k - 1; i >= 0; i-- {
		suffixCap[i] = suffixCap[i+1] + p.buckets[i].maxCap
		suffixAlcCap[i] = slices.Clone(suffixAlcCap[i+1])
		for _, a := range p.buckets[i].alcs {
			suffixAlcCap[i][a] += p.buckets[i].maxCap
		}
	}

	counts := make([]int, k)
	alcRem := slices.Clone(p.alcReq)
	amcRem := slices.Clone(p.amcLim)

	var dfs func(idx, remLen int) bool
	dfs = func(idx, remLen int) bool {
		if idx == k {
			if remLen != 0 {
				return false
			}
			for _, need := range alcRem {
				if need > 0 {
					return false
				}
			}
			return true
		}

		if remLen > suffixCap[idx] {
			return false
		}
		for a, need := range alcRem {
			if need > remLen || need > suffixAlcCap[idx][a] {
				return false
			}
		}

		b := &p.buckets[idx]
		hi := b.maxCap
		if remLen < hi {
			hi = remLen
		}
		for _, m := range b.amcs {
			if amcRem[m] < hi {
				hi = amcRem[m]
			}
		}

		lo := remLen - suffixCap[idx+1]
		if lo < 0 {
			lo = 0
		}
		for _, a := range b.alcs {
			if need := alcRem[a] - suffixAlcCap[idx+1][a]; need > lo {
				lo = need
			}
		}
		if lo > hi {
			return false
		}

		vals := make([]int, hi-lo+1)
		for i := range vals {
			vals[i] = lo + i
		}
		shuffleWithRNG(rng, vals)

		savedALC := make([]int, len(b.alcs))
		for i, a := range b.alcs {
			savedALC[i] = alcRem[a]
		}

		for _, v := range vals {
			counts[idx] = v
			for i, a := range b.alcs {
				alcRem[a] = max(0, savedALC[i]-v)
			}
			for _, m := range b.amcs {
				amcRem[m] -= v
			}

			if dfs(idx+1, remLen-v) {
				return true
			}

			for i, a := range b.alcs {
				alcRem[a] = savedALC[i]
			}
			for _, m := range b.amcs {
				amcRem[m] += v
			}
		}
		counts[idx] = 0
		return false
	}

	if !dfs(0, p.length) {
		return nil, false
	}
	return counts, true
}

func (p *compiledProblem) materialize(counts []int, rng *rngStream) []rune {
	out := make([]rune, 0, p.length)
	for bi, cnt := range counts {
		if cnt == 0 {
			continue
		}
		b := p.buckets[bi]
		runes := b.runes
		if b.charCap >= cnt {
			// Unconstrained repetition within this bucket: direct uniform sampling.
			for range cnt {
				out = append(out, runes[rng.intn(len(runes))])
			}
			continue
		}
		// Bounded repetition: O(cnt) active-pool swap-remove with zero map lookups.
		active := slices.Clone(runes)
		rem := make([]int, len(active))
		for i := range rem {
			rem[i] = b.charCap
		}
		for range cnt {
			idx := rng.intn(len(active))
			out = append(out, active[idx])
			rem[idx]--
			if rem[idx] == 0 {
				last := len(active) - 1
				active[idx] = active[last]
				rem[idx] = rem[last]
				active = active[:last]
				rem = rem[:last]
			}
		}
	}
	return out
}
