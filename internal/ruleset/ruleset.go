package ruleset

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Clean built-in VoidPass character set presets (94-char printable ASCII without
// Imcrypt's accidental duplicate trailing ']').
const (
	PresetUpper        = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	PresetLower        = "abcdefghijklmnopqrstuvwxyz"
	PresetNumeric      = "0123456789"
	PresetAlpha        = PresetUpper + PresetLower
	PresetAlnum        = PresetAlpha + PresetNumeric
	PresetSymbols      = "`~!@#$%^&*()-_=+[{]}\\|;:'\",<.>/?"
	PresetAlnumSymbols = PresetAlnum + PresetSymbols
)

// IterationConstraint bounds how many times characters from Charset must or may
// appear in a generated password.
type IterationConstraint struct {
	Type       string `json:"type"`
	Iterations int    `json:"iterations"`
	Charset    string `json:"charset"`
}

// Ruleset defines a password generation constraint profile with an exact Length.
type Ruleset struct {
	Optional             bool                  `json:"optional"`
	Length               int                   `json:"length"`
	PasswordTTLIncrement int                   `json:"passwordTTLIncrement"`
	PasswordTTLUnit      int                   `json:"passwordTTLUnit"` // 0 = day, 1 = month, 2 = year
	Reuse                bool                  `json:"reuse"`
	Charset              string                `json:"charset"`
	SameCharMax          int                   `json:"sameCharMax"`
	AtMostConstraints    []IterationConstraint `json:"atMostConstraints"`
	AtLeastConstraints   []IterationConstraint `json:"atLeastConstraints"`
}

// DefaultRuleset returns VoidPass's permanent built-in stateless default ruleset:
// 12 printable ASCII characters requiring >=1 upper, lower, digit, and symbol.
func DefaultRuleset() Ruleset {
	return Ruleset{
		Length:               12,
		PasswordTTLIncrement: 3,
		PasswordTTLUnit:      1,
		Charset:              PresetAlnumSymbols,
		AtLeastConstraints: []IterationConstraint{
			{Type: "ALC", Iterations: 1, Charset: PresetUpper},
			{Type: "ALC", Iterations: 1, Charset: PresetLower},
			{Type: "ALC", Iterations: 1, Charset: PresetNumeric},
			{Type: "ALC", Iterations: 1, Charset: PresetSymbols},
		},
	}
}

// ValidationReport reports pass/fail status for each constraint in a Ruleset.
type ValidationReport struct {
	IsValid            bool   `json:"isValid"`
	Length             bool   `json:"length"`
	SameCharMax        bool   `json:"sameCharMax"`
	Charset            bool   `json:"charset"`
	AtMostConstraints  []bool `json:"atMostConstraints"`
	AtLeastConstraints []bool `json:"atLeastConstraints"`
	PrevPasswords      bool   `json:"prevPasswords"`
}

// ValidateRuleset checks structural validity of a Ruleset's fields.
func ValidateRuleset(ruleset Ruleset) error {
	if ruleset.Length < 1 {
		return fmt.Errorf("the length must be >= 1")
	}

	if ruleset.PasswordTTLIncrement < 1 {
		return fmt.Errorf("the password TTL increment must be >= 1")
	}

	if ruleset.PasswordTTLUnit < 0 || ruleset.PasswordTTLUnit > 2 {
		return fmt.Errorf("the password TTL unit must be 0 (day), 1 (month), or 2 (year)")
	}

	if ruleset.SameCharMax < 0 {
		return fmt.Errorf("same char max must be >= 0")
	}

	if len(DedupeString(ruleset.Charset)) == 0 {
		return fmt.Errorf("charset must have at least one character")
	}

	return nil
}

// ValidatePassword validates password against ruleset and prevPasswords.
func ValidatePassword(password string, ruleset Ruleset, prevPasswords []string) (ValidationReport, error) {
	passwordLen := utf8.RuneCountInString(password)

	// booleans -> true = passed, false = failed
	vr := ValidationReport{
		Length:             passwordLen == ruleset.Length,
		SameCharMax:        !StringViolatesSameCharMaxConstraint(password, ruleset.SameCharMax),
		Charset:            !StringViolatesAllowedCharacters(password, ruleset.Charset),
		AtMostConstraints:  FindAtMostConstraintViolators(password, ruleset.AtMostConstraints),
		AtLeastConstraints: FindAtLeastConstraintViolators(password, ruleset.AtLeastConstraints),
		PrevPasswords:      !slices.Contains(prevPasswords, password),
	}

	if ruleset.Optional {
		vr.IsValid = true
		return vr, nil
	}

	cb := func(v bool, _ int) bool {
		return !v
	}

	if !vr.Length || !vr.SameCharMax || !vr.Charset || Any(vr.AtMostConstraints, cb) || Any(vr.AtLeastConstraints, cb) || !vr.PrevPasswords {
		vr.IsValid = false
		return vr, nil
	}

	vr.IsValid = true
	return vr, nil
}

func StringViolatesSameCharMaxConstraint(s string, scm int) bool {
	if scm > 0 {
		cm := make(map[rune]int)

		for _, char := range s {
			cm[char]++

			if cm[char] > scm {
				return true
			}
		}
	}

	return false
}

func StringViolatesAllowedCharacters(s, ac string) bool {
	acm := make(map[rune]bool)

	for _, r := range ac {
		acm[r] = true
	}

	for _, r := range s {
		if !acm[r] {
			return true
		}
	}

	return false
}

func FindAtMostConstraintViolators(s string, pcs []IterationConstraint) []bool {
	cm := make(map[rune]int)

	for _, char := range s {
		cm[char]++
	}

	res := make([]bool, 0, len(pcs))

	for _, pc := range pcs {
		t := 0
		seen := make(map[rune]bool)

		for _, char := range pc.Charset {
			if seen[char] {
				continue
			}
			seen[char] = true
			if count, exists := cm[char]; exists {
				t += count
			}
		}

		// true = passed, false = failed
		res = append(res, t <= pc.Iterations)
	}

	return res
}

func FindAtLeastConstraintViolators(s string, pcs []IterationConstraint) []bool {
	cm := make(map[rune]int)

	for _, char := range s {
		cm[char]++
	}

	res := make([]bool, 0, len(pcs))

	for _, pc := range pcs {
		t := 0
		seen := make(map[rune]bool)

		for _, char := range pc.Charset {
			if seen[char] {
				continue
			}
			seen[char] = true
			if count, exists := cm[char]; exists {
				t += count
			}
		}

		// true = passed, false = failed
		res = append(res, t >= pc.Iterations)
	}

	return res
}

// DedupeString returns s with duplicate runes removed, preserving first-seen order.
func DedupeString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	seen := make(map[rune]bool)
	for _, r := range s {
		if !seen[r] {
			seen[r] = true
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Any reports whether c returns true for any element of s.
func Any[T any](s []T, c func(v T, i int) bool) bool {
	for i, v := range s {
		if c(v, i) {
			return true
		}
	}
	return false
}
