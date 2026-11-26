package ruleset

import (
	"crypto/rand"
	"math/big"
	mrand "math/rand"
	"strings"
)

// String mirrors Imcrypt's utils.String: an order-independent rune multiset.
type String struct {
	Charmap map[rune]int
}

func FromString(str string) *String {
	s := String{}
	cm := make(map[rune]int)

	for _, r := range str {
		cm[r]++
	}

	s.Charmap = cm

	return &s
}

func FromCharmap(charmap map[rune]int) *String {
	cm := make(map[rune]int, len(charmap))

	for r, i := range charmap {
		cm[r] = i
	}

	return &String{cm}
}

func (s *String) Build() string {
	var b strings.Builder

	for r, i := range s.Charmap {
		for range i {
			b.WriteRune(r)
		}
	}

	return b.String()
}

func (s *String) Size() int {
	i := 0

	for _, c := range s.Charmap {
		i += c
	}

	return i
}

func (s1 *String) CompareString(s2 *String) bool {
	if len(s1.Charmap) != len(s2.Charmap) {
		return false
	}

	for a, b := range s1.Charmap {
		if c, e := s2.Charmap[a]; !e || c != b {
			return false
		}
	}

	return true
}

func (s1 *String) Merge(s2 *String) *String {
	s3 := FromCharmap(s1.Charmap)

	for r, i := range s2.Charmap {
		if v, e := s1.Charmap[r]; e {
			m := max(i, v)
			s3.Charmap[r] = m
		} else {
			s3.Charmap[r] = i
		}
	}

	return s3
}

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

func ShuffleString(s string) string {
	if len(s) == 0 {
		return s
	}

	runes := []rune(s)

	for i := len(runes) - 1; i > 0; i-- {
		j := mrand.Intn(i + 1)
		runes[i], runes[j] = runes[j], runes[i]
	}

	return string(runes)
}

func ShuffleSlice[T any](s []T) []T {
	mrand.Shuffle(len(s), func(i, j int) {
		s[i], s[j] = s[j], s[i]
	})

	return s
}

func Any[T any](s []T, c func(v T, i int) bool) bool {
	for i, v := range s {
		if c(v, i) {
			return true
		}
	}

	return false
}

// pickSingleRune mirrors gonanoid.Generate(pool, 1) using crypto/rand without
// external module dependencies.
func pickSingleRune(pool string) (string, error) {
	runes := []rune(pool)
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(runes))))
	if err != nil {
		return "", err
	}
	return string(runes[n.Int64()]), nil
}
