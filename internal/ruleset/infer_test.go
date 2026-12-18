package ruleset

import (
	"errors"
	"strings"
	"testing"
)

func TestInferMinimalDefaults(t *testing.T) {
	t.Run("disjoint numeric and alpha infer alphanumeric and length 7", func(t *testing.T) {
		in := Ruleset{
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 3, Charset: PresetNumeric},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 7 {
			t.Fatalf("Length = %d, want 7", got.Length)
		}
		if DisplayCharset(got.Charset) != "Alphanumeric" {
			t.Fatalf("DisplayCharset = %q, want Alphanumeric", DisplayCharset(got.Charset))
		}
	})

	t.Run("overlapping upper and alpha infer minimal length 4", func(t *testing.T) {
		in := Ruleset{
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 2, Charset: PresetUpper},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 4 {
			t.Fatalf("Length = %d, want 4", got.Length)
		}
		if DisplayCharset(got.Charset) != "Uppercase + Lowercase letters" {
			t.Fatalf("DisplayCharset = %q, want Uppercase + Lowercase letters", DisplayCharset(got.Charset))
		}
	})

	t.Run("three-way overlapping upper lower and alpha infer length 5", func(t *testing.T) {
		in := Ruleset{
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 2, Charset: PresetUpper},
				{Type: "ALC", Iterations: 3, Charset: PresetLower},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 5 {
			t.Fatalf("Length = %d, want 5", got.Length)
		}
	})

	t.Run("explicit length preserved when charset unset", func(t *testing.T) {
		in := Ruleset{
			Length: 10,
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 3, Charset: PresetNumeric},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 10 {
			t.Fatalf("Length = %d, want 10", got.Length)
		}
		if DisplayCharset(got.Charset) != "Alphanumeric" {
			t.Fatalf("DisplayCharset = %q, want Alphanumeric", DisplayCharset(got.Charset))
		}
	})

	t.Run("explicit charset preserved when length unset", func(t *testing.T) {
		in := Ruleset{
			Charset: PresetAlnumSymbols,
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 3, Charset: PresetNumeric},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 7 {
			t.Fatalf("Length = %d, want 7", got.Length)
		}
		if DisplayCharset(got.Charset) != "Alphanumeric + symbols" {
			t.Fatalf("DisplayCharset = %q, want Alphanumeric + symbols", DisplayCharset(got.Charset))
		}
	})

	t.Run("at-most zero excludes runes from inferred charset", func(t *testing.T) {
		in := Ruleset{
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 4, Charset: PresetAlnum},
			},
			AtMostConstraints: []IterationConstraint{
				{Type: "AMC", Iterations: 0, Charset: "01"},
			},
		}
		got, err := InferMinimalDefaults(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Length != 4 {
			t.Fatalf("Length = %d, want 4", got.Length)
		}
		if strings.ContainsAny(got.Charset, "01") {
			t.Fatalf("expected 0 and 1 excluded from inferred charset, got %q", got.Charset)
		}
	})

	t.Run("errors when no at-least constraint can satisfy missing fields", func(t *testing.T) {
		cases := []struct {
			name string
			in   Ruleset
			want error
		}{
			{
				name: "empty",
				in:   Ruleset{},
				want: ErrCharsetRequired,
			},
			{
				name: "length only",
				in:   Ruleset{Length: 12},
				want: ErrCharsetRequired,
			},
			{
				name: "charset only",
				in:   Ruleset{Charset: PresetAlnum},
				want: ErrLengthRequired,
			},
			{
				name: "at-most only",
				in: Ruleset{
					AtMostConstraints: []IterationConstraint{{Type: "AMC", Iterations: 2, Charset: PresetSymbols}},
				},
				want: ErrCharsetRequired,
			},
			{
				name: "same-char-max only with length",
				in: Ruleset{
					Length:                 12,
					SameCharMaxConstraints: []IterationConstraint{{Type: "SCM", Iterations: 2, Charset: PresetAlnum}},
				},
				want: ErrCharsetRequired,
			},
			{
				name: "at-most only with charset",
				in: Ruleset{
					Charset:           PresetAlnum,
					AtMostConstraints: []IterationConstraint{{Type: "AMC", Iterations: 2, Charset: PresetNumeric}},
				},
				want: ErrLengthRequired,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := InferMinimalDefaults(tc.in)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
			})
		}
	})

	t.Run("explicit length too short reports minimum required length", func(t *testing.T) {
		in := Ruleset{
			Length: 5,
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 3, Charset: PresetNumeric},
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		_, err := InferMinimalDefaults(in)
		if err == nil || !strings.Contains(err.Error(), "minimum length for these constraints is 7") {
			t.Fatalf("expected minimum length 7 error, got %v", err)
		}
	})

	t.Run("explicit charset mismatch reports error", func(t *testing.T) {
		in := Ruleset{
			Charset: PresetNumeric,
			AtLeastConstraints: []IterationConstraint{
				{Type: "ALC", Iterations: 4, Charset: PresetAlpha},
			},
		}
		_, err := InferMinimalDefaults(in)
		if err == nil || !strings.Contains(err.Error(), "cannot satisfy") {
			t.Fatalf("expected charset mismatch error, got %v", err)
		}
	})
}
