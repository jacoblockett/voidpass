package ruleset

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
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
