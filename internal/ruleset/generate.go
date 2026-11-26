package ruleset

import (
	"fmt"
	"slices"
	"strings"
)

// ConstraintWithMap holds an AtMostConstraint's limit and rune lookup map.
type ConstraintWithMap struct {
	Iterations int
	CharsetMap map[rune]bool
}

// Generate creates a password satisfying ruleset and excluding previousPasswords.
// Increment 1: exact Length + all 6 Imcrypt algorithm bugs fixed.
func Generate(ruleset Ruleset, previousPasswords []string) (string, error) {
	if ruleset.Length < 1 {
		return "", fmt.Errorf("the length must be >= 1")
	}

	accm := make(map[rune]bool)
	for _, r := range ruleset.Charset {
		accm[r] = true
	}

	amcm := make([]ConstraintWithMap, 0, len(ruleset.AtMostConstraints))
	for _, amc := range ruleset.AtMostConstraints {
		cm := make(map[rune]bool)
		for _, r := range amc.Charset {
			cm[r] = true
		}
		amcm = append(amcm, ConstraintWithMap{amc.Iterations, cm})
	}

	var blocks [][]*String
	for _, alc := range ruleset.AtLeastConstraints {
		block := CalculateStarsAndBars(alc, accm)
		if len(block) == 0 && alc.Iterations > 0 {
			return "", fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}
		blocks = append(blocks, ShuffleSlice(block))
	}

	if len(blocks) > 0 {
		blocks = ShuffleSlice(blocks)

		var rec func(i int, buf *String) (string, error)
		rec = func(i int, buf *String) (string, error) {
			if i == len(blocks) {
				return AttemptGeneration(buf, accm, ruleset.SameCharMax, ruleset.Length, amcm, previousPasswords)
			}

			for j := 0; j < len(blocks[i]); j++ {
				m, err := MergeCandidates(buf, blocks[i][j], ruleset, amcm)
				if err != nil {
					continue
				}

				s, err := rec(i+1, m)
				if err == nil {
					return s, nil
				}
			}

			return "", fmt.Errorf("failed")
		}

		s, err := rec(0, FromString(""))
		if err != nil {
			return "", fmt.Errorf("generation is impossible because the given constraints conflict with each other")
		}

		return s, nil
	}

	s, err := AttemptGeneration(FromString(""), accm, ruleset.SameCharMax, ruleset.Length, amcm, previousPasswords)
	if err != nil {
		return "", fmt.Errorf("failed to generate a string from the given constraints")
	}

	return s, nil
}

// CalculateStarsAndBars enumerates all anagrammatically unique multicombinations
// of length alc.Iterations drawn from allowed runes in alc.Charset.
// Fixes: skips disallowed runes instead of returning early, and pre-sorts +
// deduplicates runes so cur is never mutated in place during backtracking.
func CalculateStarsAndBars(alc IterationConstraint, accm map[rune]bool) []*String {
	if alc.Iterations <= 0 {
		return []*String{FromString("")}
	}

	seenRune := make(map[rune]bool)
	runes := make([]rune, 0, len(alc.Charset))
	for _, r := range alc.Charset {
		if !accm[r] || seenRune[r] {
			continue
		}
		seenRune[r] = true
		runes = append(runes, r)
	}
	slices.Sort(runes)

	if len(runes) == 0 {
		return nil
	}

	cur := make([]rune, 0, alc.Iterations)
	var (
		rec func(start, depth int)
		buf []*String
	)

	rec = func(start, depth int) {
		if depth == alc.Iterations {
			// Because runes is deduplicated and sorted, every non-decreasing
			// index path yields a unique multiset without mutating cur.
			buf = append(buf, FromString(string(cur)))
			return
		}

		for i := start; i < len(runes); i++ {
			cur = append(cur, runes[i])
			rec(i, depth+1)
			cur = cur[:len(cur)-1]
		}
	}

	rec(0, 0)

	return buf
}

// MergeCandidates merges two multisets via element-wise max and enforces
// SameCharMax, AtMostConstraints, and exact Length upper bound.
func MergeCandidates(ca, cb *String, ruleset Ruleset, amcm []ConstraintWithMap) (*String, error) {
	m := ca.Merge(cb)

	if ruleset.SameCharMax > 0 {
		for _, i := range m.Charmap {
			if i > ruleset.SameCharMax {
				return nil, fmt.Errorf("merge failed")
			}
		}
	}

	for _, amc := range amcm {
		b := 0
		for r := range amc.CharsetMap {
			b += m.Charmap[r]
			if b > amc.Iterations {
				return nil, fmt.Errorf("merge failed")
			}
		}
	}

	if m.Size() > ruleset.Length {
		return nil, fmt.Errorf("merge failed")
	}

	return m, nil
}

// AttemptGeneration clones base, fills remaining slots up to exact length using
// eligible runes from GetCharPool, and shuffles while avoiding previousPasswords.
func AttemptGeneration(base *String, allowedCharmap map[rune]bool, sameCharMax, length int, amcm []ConstraintWithMap, previousPasswords []string) (string, error) {
	if base.Size() > length {
		return "", fmt.Errorf("failed to generate a string from the given constraints due to length overflow")
	}

	work := FromCharmap(base.Charmap)
	pool := GetCharPool(allowedCharmap, sameCharMax, amcm, work)

	for work.Size() < length {
		if len(pool) == 0 {
			return "", fmt.Errorf("failed to generate a string from the given constraints due to exhaustion")
		}

		g, _ := pickSingleRune(pool)
		for _, r := range g {
			work.Charmap[r]++
		}

		pool = GetCharPool(allowedCharmap, sameCharMax, amcm, work)
	}

	s := work.Build()
	for range min(len(s), 5) {
		s = ShuffleString(s)
		if !slices.Contains(previousPasswords, s) {
			return s, nil
		}
	}

	return "", fmt.Errorf("failed to generate a string from the given constraints due to previous passwords")
}

// GetCharPool returns all runes from allowedCharmap that can still be appended
// without violating sameCharMax or any AtMostConstraint.
// Fix: gates atBudget[i] on amc.CharsetMap[r] so saturating one AMC only blocks
// runes in that AMC rather than emptying the entire pool.
func GetCharPool(allowedCharmap map[rune]bool, sameCharMax int, amcm []ConstraintWithMap, s *String) string {
	var sb strings.Builder

	usage := make([]int, len(amcm))
	atBudget := make([]bool, len(amcm))

	for i, amc := range amcm {
		b := 0
		for r, c := range s.Charmap {
			if amc.CharsetMap[r] {
				b += c
				if b >= amc.Iterations {
					atBudget[i] = true
					break
				}
			}
		}
		usage[i] = b
	}

mainloop:
	for r := range allowedCharmap {
		if sameCharMax > 0 && s.Charmap[r] >= sameCharMax {
			continue
		}

		for i, amc := range amcm {
			if amc.CharsetMap[r] && (atBudget[i] || usage[i]+1 > amc.Iterations) {
				continue mainloop
			}
		}

		sb.WriteRune(r)
	}

	return sb.String()
}
