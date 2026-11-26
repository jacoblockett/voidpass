package ruleset

import "testing"

func BenchmarkGenerate_VoidPassDefault(b *testing.B) {
	r := baseRule(12, 12, csAlnumSymbols)
	r.AtLeastConstraints = []IterationConstraint{
		alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSymbols),
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerate_AtLeast3UpperLowerDigit(b *testing.B) {
	r := baseRule(16, 16, csAlnumSymbols)
	r.AtLeastConstraints = []IterationConstraint{
		alc(3, csUpper), alc(3, csLower), alc(3, csDigits),
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerate_AtLeast4Upper(b *testing.B) {
	r := baseRule(16, 16, csAlnumSymbols)
	r.AtLeastConstraints = []IterationConstraint{
		alc(4, csUpper), alc(2, csDigits),
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerate_AtLeast5Upper(b *testing.B) {
	r := baseRule(16, 16, csAlnumSymbols)
	r.AtLeastConstraints = []IterationConstraint{
		alc(5, csUpper),
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerate_AtLeast4AlnumSorted(b *testing.B) {
	sortedAlnum := csDigits + csUpper + csLower
	r := baseRule(16, 16, sortedAlnum)
	r.AtLeastConstraints = []IterationConstraint{
		alc(4, sortedAlnum),
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}
