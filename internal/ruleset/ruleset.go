package ruleset

import (
	"fmt"
	"slices"
	"unicode/utf8"
)

// IterationConstraint mirrors Imcrypt's database.IterationConstraint.
type IterationConstraint struct {
	Type       string `json:"type"`
	Iterations int    `json:"iterations"`
	Charset    string `json:"charset"`
}

// Ruleset mirrors Imcrypt's database.Ruleset verbatim.
type Ruleset struct {
	Optional             bool                  `json:"optional"`
	MinLength            int                   `json:"minLength"`
	MaxLength            int                   `json:"maxLength"`
	PasswordTTLIncrement int                   `json:"passwordTTLIncrement"`
	PasswordTTLUnit      int                   `json:"passwordTTLUnit"` // 0 = day, 1 = month, 2 = year
	Reuse                bool                  `json:"reuse"`
	Charset              string                `json:"charset"`
	SameCharMax          int                   `json:"sameCharMax"`
	AtMostConstraints    []IterationConstraint `json:"atMostConstraints"`
	AtLeastConstraints   []IterationConstraint `json:"atLeastConstraints"`
}

// ValidationReport mirrors Imcrypt's database.ValidationReport verbatim.
type ValidationReport struct {
	IsValid            bool   `json:"isValid"`
	MinLength          bool   `json:"minLength"`
	MaxLength          bool   `json:"maxLength"`
	SameCharMax        bool   `json:"sameCharMax"`
	Charset            bool   `json:"charset"`
	AtMostConstraints  []bool `json:"atMostConstraints"`
	AtLeastConstraints []bool `json:"atLeastConstraints"`
	PrevPasswords      bool   `json:"prevPasswords"`
}

// ValidateRuleset mirrors Imcrypt's Database.ValidateRuleset verbatim.
func ValidateRuleset(ruleset Ruleset) error {
	if ruleset.MinLength < 1 {
		return fmt.Errorf("the minimum length must be >= 1")
	}

	if ruleset.MaxLength < 1 {
		return fmt.Errorf("the maximum length must be >= 1")
	}

	if ruleset.MinLength > ruleset.MaxLength {
		return fmt.Errorf("the minimum length exceeds the maximum length (%v > %v)", ruleset.MinLength, ruleset.MaxLength)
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

// ValidatePassword mirrors Imcrypt's Database.ValidatePassword verbatim
// (using stdlib utf8.RuneCountInString for zero-dependency portability).
func ValidatePassword(password string, ruleset Ruleset, prevPasswords []string) (ValidationReport, error) {
	passwordLen := utf8.RuneCountInString(password)

	// booleans -> true = passed, false = failed
	vr := ValidationReport{
		MinLength:          passwordLen >= ruleset.MinLength,
		MaxLength:          passwordLen <= ruleset.MaxLength,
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

	if !vr.MinLength || !vr.MaxLength || !vr.SameCharMax || !vr.Charset || Any(vr.AtMostConstraints, cb) || Any(vr.AtLeastConstraints, cb) || !vr.PrevPasswords {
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

	res := []bool{}

	for _, pc := range pcs {
		t := 0

		for _, char := range pc.Charset {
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

	res := []bool{}

	for _, pc := range pcs {
		t := 0

		for _, char := range pc.Charset {
			if count, exists := cm[char]; exists {
				t += count
			}
		}

		// true = passed, false = failed
		res = append(res, t >= pc.Iterations)
	}

	return res
}
