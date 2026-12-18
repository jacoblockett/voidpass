package ruleset

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	// ErrCharsetRequired indicates no charset was provided and no at-least constraint defines allowed characters.
	ErrCharsetRequired = errors.New("charset is required when no at-least constraint specifies characters")
	// ErrLengthRequired indicates no length was provided and no at-least constraint establishes a minimum length.
	ErrLengthRequired = errors.New("length is required when no at-least constraint is set")
)

type presetEntry struct {
	name      string
	canonical string
}

var sortedPresets = []presetEntry{
	{name: "Alphanumeric + symbols", canonical: normalizeSortedRunes(PresetAlnumSymbols)},
	{name: "Alphanumeric", canonical: normalizeSortedRunes(PresetAlnum)},
	{name: "Uppercase + Lowercase letters", canonical: normalizeSortedRunes(PresetAlpha)},
	{name: "Uppercase letters", canonical: normalizeSortedRunes(PresetUpper)},
	{name: "Lowercase letters", canonical: normalizeSortedRunes(PresetLower)},
	{name: "Numbers", canonical: normalizeSortedRunes(PresetNumeric)},
	{name: "Symbols", canonical: normalizeSortedRunes(PresetSymbols)},
}

func normalizeSortedRunes(s string) string {
	rs := []rune(DedupeString(s))
	slices.Sort(rs)
	return string(rs)
}

// PresetName recognizes whether charset matches any built-in preset after
// deduplicating and sorting its characters.
func PresetName(charset string) (string, bool) {
	norm := normalizeSortedRunes(charset)
	for _, p := range sortedPresets {
		if norm == p.canonical {
			return p.name, true
		}
	}
	return "", false
}

// DisplayCharset returns the matching built-in preset name when charset equals
// a preset, or the deduplicated literal character string otherwise.
func DisplayCharset(charset string) string {
	if name, ok := PresetName(charset); ok {
		return name
	}
	return DedupeString(charset)
}

// ResolveCharset expands a named preset (case-insensitive) or returns the
// literal deduplicated character set string.
func ResolveCharset(spec string) string {
	switch strings.ToLower(strings.TrimSpace(spec)) {
	case "alnum-symbols", "alnum_symbols", "all", "ascii":
		return PresetAlnumSymbols
	case "alnum", "alphanumeric":
		return PresetAlnum
	case "alpha", "alphabetic", "letters":
		return PresetAlpha
	case "upper", "uppercase":
		return PresetUpper
	case "lower", "lowercase":
		return PresetLower
	case "numeric", "digit", "digits", "numbers":
		return PresetNumeric
	case "symbol", "symbols", "special":
		return PresetSymbols
	default:
		return DedupeString(spec)
	}
}

// ParseConstraint parses "<N>:<preset|chars>" into an IterationConstraint.
// kind must be "ALC" (N >= 1), "AMC" (N >= 0), or "SCM" (N >= 1).
func ParseConstraint(kind, spec string) (IterationConstraint, error) {
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return IterationConstraint{}, fmt.Errorf("invalid constraint %q (expected N:class_or_chars, e.g. 2:upper or 1:!@#$)", spec)
	}

	n, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return IterationConstraint{}, fmt.Errorf("invalid constraint count in %q", spec)
	}
	switch kind {
	case "ALC":
		if n < 1 {
			return IterationConstraint{}, fmt.Errorf("at-least count must be >= 1 in %q", spec)
		}
	case "AMC":
		if n < 0 {
			return IterationConstraint{}, fmt.Errorf("at-most count must be >= 0 in %q", spec)
		}
	case "SCM":
		if n < 1 {
			return IterationConstraint{}, fmt.Errorf("same-char max count must be >= 1 in %q", spec)
		}
	}

	cs := ResolveCharset(parts[1])
	if len(cs) == 0 {
		return IterationConstraint{}, fmt.Errorf("empty charset in constraint %q", spec)
	}
	return IterationConstraint{Type: kind, Iterations: n, Charset: cs}, nil
}

// CheckSatisfiable verifies that a ruleset is both structurally valid and
// capable of generating at least one valid password.
func CheckSatisfiable(r Ruleset) error {
	if r.Length < 1 {
		return fmt.Errorf("length must be >= 1")
	}
	for _, c := range r.SameCharMaxConstraints {
		if c.Iterations < 1 {
			return fmt.Errorf("same-char max count must be >= 1")
		}
	}
	if len(DedupeString(r.Charset)) == 0 {
		return fmt.Errorf("charset must contain at least one character")
	}
	_, err := GenerateDeterministic(r, []byte("voidpass:satisfiability-check"), nil)
	return err
}

func forbiddenRuneSet(amcs, scms []IterationConstraint) map[rune]bool {
	forbidden := make(map[rune]bool)
	for _, c := range amcs {
		if c.Iterations == 0 {
			for _, r := range c.Charset {
				forbidden[r] = true
			}
		}
	}
	for _, c := range scms {
		if c.Iterations == 0 {
			for _, r := range c.Charset {
				forbidden[r] = true
			}
		}
	}
	return forbidden
}

// InferMinimalCharset returns the minimal deduplicated character set required
// by positive at-least constraints, excluding runes banned by at-most 0 or
// same-char-max 0 constraints. Returns ErrCharsetRequired when no positive
// at-least constraint provides characters.
func InferMinimalCharset(alcs, amcs, scms []IterationConstraint) (string, error) {
	hasPositiveALC := false
	for _, alc := range alcs {
		if alc.Iterations > 0 && len(DedupeString(alc.Charset)) > 0 {
			hasPositiveALC = true
			break
		}
	}
	if !hasPositiveALC {
		return "", ErrCharsetRequired
	}

	forbidden := forbiddenRuneSet(amcs, scms)
	seen := make(map[rune]bool)
	var b strings.Builder
	for _, alc := range alcs {
		if alc.Iterations <= 0 {
			continue
		}
		for _, r := range alc.Charset {
			if forbidden[r] || seen[r] {
				continue
			}
			seen[r] = true
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("generation is impossible because the given constraints conflict with each other")
	}
	return b.String(), nil
}

// InferMinimalDefaults fills missing Charset and/or Length fields on r with the
// minimal satisfiable values implied by r's at-least constraints, and validates
// that the resulting ruleset is satisfiable.
func InferMinimalDefaults(r Ruleset) (Ruleset, error) {
	explicitCharset := strings.TrimSpace(r.Charset) != ""
	explicitLength := r.Length > 0

	if !explicitCharset {
		cs, err := InferMinimalCharset(r.AtLeastConstraints, r.AtMostConstraints, r.SameCharMaxConstraints)
		if err != nil {
			return Ruleset{}, err
		}
		r.Charset = cs
	} else {
		r.Charset = DedupeString(r.Charset)
	}

	forbidden := forbiddenRuneSet(r.AtMostConstraints, r.SameCharMaxConstraints)
	active := make(map[rune]bool, len(r.Charset))
	for _, char := range r.Charset {
		if !forbidden[char] {
			active[char] = true
		}
	}
	if len(active) == 0 {
		return Ruleset{}, fmt.Errorf("generation is impossible because the given constraints conflict with each other")
	}

	var posALCs []IterationConstraint
	for _, alc := range r.AtLeastConstraints {
		if alc.Iterations <= 0 {
			continue
		}
		overlap := false
		for _, char := range alc.Charset {
			if active[char] {
				overlap = true
				break
			}
		}
		if !overlap {
			return Ruleset{}, fmt.Errorf("charset %q cannot satisfy at-least %d of %s", DisplayCharset(r.Charset), alc.Iterations, DisplayCharset(alc.Charset))
		}
		posALCs = append(posALCs, alc)
	}

	minL, maxL := 0, 0
	if len(posALCs) > 0 {
		disjoint := true
		seenInALCs := make(map[rune]bool)
		for _, alc := range posALCs {
			if alc.Iterations > minL {
				minL = alc.Iterations
			}
			maxL += alc.Iterations
			alcSeen := make(map[rune]bool)
			for _, char := range alc.Charset {
				if !active[char] || alcSeen[char] {
					continue
				}
				alcSeen[char] = true
				if seenInALCs[char] {
					disjoint = false
				}
				seenInALCs[char] = true
			}
		}
		if disjoint {
			minL = maxL
		}
	}

	if !explicitLength {
		if len(posALCs) == 0 {
			return Ruleset{}, ErrLengthRequired
		}
		for l := minL; l <= maxL; l++ {
			cand := r
			cand.Length = l
			if err := CheckSatisfiable(cand); err == nil {
				return cand, nil
			}
		}
		cand := r
		cand.Length = maxL
		return Ruleset{}, CheckSatisfiable(cand)
	}

	if err := CheckSatisfiable(r); err != nil {
		if len(posALCs) > 0 && r.Length < maxL {
			start := minL
			if r.Length+1 > start {
				start = r.Length + 1
			}
			for l := start; l <= maxL; l++ {
				cand := r
				cand.Length = l
				if CheckSatisfiable(cand) == nil {
					return Ruleset{}, fmt.Errorf("length %d is too short; minimum length for these constraints is %d", r.Length, l)
				}
			}
		}
		return Ruleset{}, err
	}
	return r, nil
}

// CanonicalString returns a stable, order-independent canonical representation
// of r's generation-relevant fields for mixing into deterministic password seeds.
func (r Ruleset) CanonicalString() string {
	type canonConstraint struct {
		N int    `json:"n"`
		C string `json:"c"`
	}
	normList := func(in []IterationConstraint) []canonConstraint {
		out := make([]canonConstraint, 0, len(in))
		for _, c := range in {
			out = append(out, canonConstraint{N: c.Iterations, C: normalizeSortedRunes(c.Charset)})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].N != out[j].N {
				return out[i].N < out[j].N
			}
			return out[i].C < out[j].C
		})
		return out
	}

	payload := struct {
		L   int               `json:"l"`
		C   string            `json:"c"`
		SCM []canonConstraint `json:"scm,omitempty"`
		ALC []canonConstraint `json:"alc,omitempty"`
		AMC []canonConstraint `json:"amc,omitempty"`
	}{
		L:   r.Length,
		C:   normalizeSortedRunes(r.Charset),
		SCM: normList(r.SameCharMaxConstraints),
		ALC: normList(r.AtLeastConstraints),
		AMC: normList(r.AtMostConstraints),
	}
	b, _ := json.Marshal(payload)
	return string(b)
}
