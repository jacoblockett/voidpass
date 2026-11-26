package ruleset

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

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
// kind must be "ALC" (N >= 1) or "AMC" (N >= 0).
func ParseConstraint(kind, spec string) (IterationConstraint, error) {
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return IterationConstraint{}, fmt.Errorf("invalid constraint %q (expected N:class_or_chars, e.g. 2:upper or 1:!@#$)", spec)
	}

	n, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return IterationConstraint{}, fmt.Errorf("invalid constraint count in %q", spec)
	}
	if kind == "ALC" && n < 1 {
		return IterationConstraint{}, fmt.Errorf("at-least count must be >= 1 in %q", spec)
	}
	if kind == "AMC" && n < 0 {
		return IterationConstraint{}, fmt.Errorf("at-most count must be >= 0 in %q", spec)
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
	if r.SameCharMax < 0 {
		return fmt.Errorf("same-char-max must be >= 0")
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
	normSet := func(s string) string {
		rs := []rune(DedupeString(s))
		slices.Sort(rs)
		return string(rs)
	}
	normList := func(in []IterationConstraint) []canonConstraint {
		out := make([]canonConstraint, 0, len(in))
		for _, c := range in {
			out = append(out, canonConstraint{N: c.Iterations, C: normSet(c.Charset)})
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
		SCM int               `json:"scm"`
		ALC []canonConstraint `json:"alc,omitempty"`
		AMC []canonConstraint `json:"amc,omitempty"`
	}{
		L:   r.Length,
		C:   normSet(r.Charset),
		SCM: r.SameCharMax,
		ALC: normList(r.AtLeastConstraints),
		AMC: normList(r.AtMostConstraints),
	}
	b, _ := json.Marshal(payload)
	return string(b)
}
