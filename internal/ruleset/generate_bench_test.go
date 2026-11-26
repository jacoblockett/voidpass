package ruleset

import "testing"

func BenchmarkGenerate_VoidPassDefault(b *testing.B) {
	r := DefaultRuleset()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Generate(r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerate_AtLeast3UpperLowerDigit(b *testing.B) {
	r := baseRule(16, csAlnumSymbols)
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
	r := baseRule(16, csAlnumSymbols)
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
	r := baseRule(16, csAlnumSymbols)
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
	r := baseRule(16, sortedAlnum)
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
