package ruleset

import (
	"encoding/json"
	"slices"
	"testing"
	"unicode/utf8"
)

const (
	csUpper        = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	csLower        = "abcdefghijklmnopqrstuvwxyz"
	csDigits       = "0123456789"
	csAlpha        = csUpper + csLower
	csAlnum        = csAlpha + csDigits
	csSymbols      = "`~!@#$%^&*()-_=+[{]}\\|;:'\",<.>/?"
	csAlnumSymbols = csAlnum + csSymbols
	csSafeSymbols  = "!@#$%^&*()-_=+"
	csReadable     = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	csHexLower     = "0123456789abcdef"
	csHexUpper     = "0123456789ABCDEF"
	csBase32       = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	csBase58       = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	csURLSafe      = csAlnum + "-_"
	csVowels       = "aeiou"
	csConsonants   = "bcdfghjklmnpqrstvwxyz"
	csBinary       = "01"
	csOctal        = "01234567"
	csGreek        = "αβγδεζηθικλμνξοπρστυφχψω"
	csAccented     = "áéíóúñüçÁÉÍÓÚÑÜÇ"
)

func alc(n int, cs string) IterationConstraint {
	return IterationConstraint{Type: "ALC", Iterations: n, Charset: cs}
}

func amc(n int, cs string) IterationConstraint {
	return IterationConstraint{Type: "AMC", Iterations: n, Charset: cs}
}

func baseRule(minL, maxL int, cs string) Ruleset {
	return Ruleset{
		MinLength:            minL,
		MaxLength:            maxL,
		PasswordTTLIncrement: 3,
		PasswordTTLUnit:      1,
		Charset:              cs,
	}
}

func Test100UniqueRulesets(t *testing.T) {
	type testCase struct {
		name string
		rule Ruleset
		prev []string
	}

	cases := []testCase{
		// 1-10: Length & base charset presets
		{name: "001_exact_1_digit", rule: baseRule(1, 1, csDigits)},
		{name: "002_exact_4_numeric", rule: baseRule(4, 4, csDigits)},
		{name: "003_exact_8_lower", rule: baseRule(8, 8, csLower)},
		{name: "004_exact_12_upper", rule: baseRule(12, 12, csUpper)},
		{name: "005_exact_16_alpha", rule: baseRule(16, 16, csAlpha)},
		{name: "006_exact_20_alnum", rule: baseRule(20, 20, csAlnum)},
		{name: "007_exact_24_alnum_symbols", rule: baseRule(24, 24, csAlnumSymbols)},
		{name: "008_exact_32_hex_lower", rule: baseRule(32, 32, csHexLower)},
		{name: "009_range_8_to_16_alnum_symbols", rule: baseRule(8, 16, csAlnumSymbols)},
		{name: "010_exact_64_urlsafe", rule: baseRule(64, 64, csURLSafe)},

		// 11-20: SameCharMax (SCM) combinations
		{name: "011_scm1_len4_digits", rule: func() Ruleset { r := baseRule(4, 4, csDigits); r.SameCharMax = 1; return r }()},
		{name: "012_scm1_len10_all_digits", rule: func() Ruleset { r := baseRule(10, 10, csDigits); r.SameCharMax = 1; return r }()},
		{name: "013_scm1_len16_hex_upper", rule: func() Ruleset { r := baseRule(16, 16, csHexUpper); r.SameCharMax = 1; return r }()},
		{name: "014_scm1_len26_all_upper", rule: func() Ruleset { r := baseRule(26, 26, csUpper); r.SameCharMax = 1; return r }()},
		{name: "015_scm1_len32_base32", rule: func() Ruleset { r := baseRule(32, 32, csBase32); r.SameCharMax = 1; return r }()},
		{name: "016_scm1_len52_all_alpha", rule: func() Ruleset { r := baseRule(52, 52, csAlpha); r.SameCharMax = 1; return r }()},
		{name: "017_scm2_len4_binary", rule: func() Ruleset { r := baseRule(4, 4, csBinary); r.SameCharMax = 2; return r }()},
		{name: "018_scm2_len16_octal", rule: func() Ruleset { r := baseRule(16, 16, csOctal); r.SameCharMax = 2; return r }()},
		{name: "019_scm3_len24_digits", rule: func() Ruleset { r := baseRule(24, 24, csDigits); r.SameCharMax = 3; return r }()},
		{name: "020_scm2_range_12_20_alnum", rule: func() Ruleset { r := baseRule(12, 20, csAlnum); r.SameCharMax = 2; return r }()},

		// 21-30: Single AtLeastConstraint (ALC)
		{name: "021_alc_1_upper_len12", rule: func() Ruleset { r := baseRule(12, 12, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper)}; return r }()},
		{name: "022_alc_2_digits_len10", rule: func() Ruleset { r := baseRule(10, 10, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(2, csDigits)}; return r }()},
		{name: "023_alc_3_digits_len12", rule: func() Ruleset { r := baseRule(12, 12, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(3, csDigits)}; return r }()},
		{name: "024_alc_2_safe_symbols_len14", rule: func() Ruleset {
			r := baseRule(14, 14, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "025_alc_1_lower_len8", rule: func() Ruleset { r := baseRule(8, 8, csAlpha); r.AtLeastConstraints = []IterationConstraint{alc(1, csLower)}; return r }()},
		{name: "026_alc_3_hex_letters_len16", rule: func() Ruleset { r := baseRule(16, 16, csHexLower); r.AtLeastConstraints = []IterationConstraint{alc(3, "abcdef")}; return r }()},
		{name: "027_alc_4_vowels_len12", rule: func() Ruleset { r := baseRule(12, 12, csLower); r.AtLeastConstraints = []IterationConstraint{alc(4, csVowels)}; return r }()},
		{name: "028_alc_2_custom_punct_len16", rule: func() Ruleset { r := baseRule(16, 16, csAlnumSymbols); r.AtLeastConstraints = []IterationConstraint{alc(2, "!@#?")}; return r }()},
		{name: "029_alc_3_short_upper_len9", rule: func() Ruleset { r := baseRule(9, 9, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(3, "ABCDEF")}; return r }()},
		{name: "030_alc_2_greek_len10", rule: func() Ruleset { r := baseRule(10, 10, csAlnum+csGreek); r.AtLeastConstraints = []IterationConstraint{alc(2, "αβγδε")}; return r }()},

		// 31-40: Multi-ALC disjoint character classes
		{name: "031_voidpass_default_12_4class", rule: func() Ruleset {
			r := baseRule(12, 12, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSymbols)}
			return r
		}()},
		{name: "032_len16_2each_4class", rule: func() Ruleset {
			r := baseRule(16, 16, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "033_len20_upper_lower_2dig_1sym", rule: func() Ruleset {
			r := baseRule(20, 20, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(2, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},
		{name: "034_len4_exact_4class", rule: func() Ruleset {
			r := baseRule(4, 4, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSymbols)}
			return r
		}()},
		{name: "035_len8_exact_2each_4class", rule: func() Ruleset {
			r := baseRule(8, 8, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "036_len10_3class_alnum", rule: func() Ruleset {
			r := baseRule(10, 10, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "037_len18_readable_3class", rule: func() Ruleset {
			r := baseRule(18, 18, csReadable)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "ABCDEFGHJKLMNPQRSTUVWXYZ"), alc(2, "abcdefghijkmnopqrstuvwxyz"), alc(2, "23456789")}
			return r
		}()},
		{name: "038_len12_hex_digits_and_letters", rule: func() Ruleset {
			r := baseRule(12, 12, csHexUpper)
			r.AtLeastConstraints = []IterationConstraint{alc(3, csDigits), alc(3, "ABCDEF")}
			return r
		}()},
		{name: "039_len14_vowels_and_consonants", rule: func() Ruleset {
			r := baseRule(14, 14, csLower)
			r.AtLeastConstraints = []IterationConstraint{alc(3, csVowels), alc(2, csConsonants)}
			return r
		}()},
		{name: "040_len15_base32_alpha_and_digits", rule: func() Ruleset {
			r := baseRule(15, 15, csBase32)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(3, "234567")}
			return r
		}()},

		// 41-50: Overlapping ALCs (exercises multiset Merge max-reuse)
		{name: "041_overlap_2sets_exact_len2", rule: func() Ruleset {
			r := baseRule(2, 2, "abcdefghi")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcdef"), alc(2, "defghi")}
			return r
		}()},
		{name: "042_overlap_3sets_exact_len2", rule: func() Ruleset {
			r := baseRule(2, 2, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "cdef"), alc(2, "cdgh")}
			return r
		}()},
		{name: "043_overlap_subset_vowels_in_lower", rule: func() Ruleset {
			r := baseRule(6, 6, csLower)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csVowels), alc(2, "aeiouxyz")}
			return r
		}()},
		{name: "044_overlap_digits_in_hex_exact_len3", rule: func() Ruleset {
			r := baseRule(3, 3, csHexLower)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0123456789"), alc(2, "012345abcdef")}
			return r
		}()},
		{name: "045_overlap_with_scm1_exact_len3", rule: func() Ruleset {
			r := baseRule(3, 3, "abcdef")
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "bcde"), alc(2, "cdef")}
			return r
		}()},
		{name: "046_overlap_with_scm2_len6", rule: func() Ruleset {
			r := baseRule(6, 6, "0123456789ab")
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(3, "012345"), alc(3, "345678")}
			return r
		}()},
		{name: "047_overlap_single_intersection_len1", rule: func() Ruleset {
			r := baseRule(1, 1, "abcde")
			r.AtLeastConstraints = []IterationConstraint{alc(1, "abc"), alc(1, "cde")}
			return r
		}()},
		{name: "048_overlap_range_3_to_8", rule: func() Ruleset {
			r := baseRule(3, 8, "abcdefghij")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcde"), alc(2, "defgh")}
			return r
		}()},
		{name: "049_overlap_symbols_and_safe", rule: func() Ruleset {
			r := baseRule(12, 12, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csSafeSymbols), alc(2, "!@#$%?")}
			return r
		}()},
		{name: "050_overlap_chain_4_alcs_len5", rule: func() Ruleset {
			r := baseRule(5, 5, "abcdefgh")
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abc"), alc(2, "bcd"), alc(2, "cde"), alc(2, "def")}
			return r
		}()},

		// 51-60: AtMostConstraints (AMC) in MergeCandidates (exact ALC-filled or non-saturating budgets)
		{name: "051_amc_ban_0_on_exact_len4", rule: func() Ruleset {
			r := baseRule(4, 4, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(4, "abcdefgh")}
			r.AtMostConstraints = []IterationConstraint{amc(0, "gh")}
			return r
		}()},
		{name: "052_amc_ban_vowels_exact_len3", rule: func() Ruleset {
			r := baseRule(3, 3, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(3, "abcdefgh")}
			r.AtMostConstraints = []IterationConstraint{amc(0, "ae")}
			return r
		}()},
		{name: "053_amc_cap1_digits_exact_len4", rule: func() Ruleset {
			r := baseRule(4, 4, "abcd0123")
			r.AtLeastConstraints = []IterationConstraint{alc(1, "0123"), alc(3, "abcd")}
			r.AtMostConstraints = []IterationConstraint{amc(1, "0123")}
			return r
		}()},
		{name: "054_amc_exact_count_2_digits_len5", rule: func() Ruleset {
			r := baseRule(5, 5, "abcde01234")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "01234"), alc(3, "abcde")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "01234")}
			return r
		}()},
		{name: "055_amc_two_caps_exact_len6", rule: func() Ruleset {
			r := baseRule(6, 6, "ABCDabcd0123")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "ABCD"), alc(2, "abcd"), alc(2, "0123")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "ABCD"), amc(2, "0123")}
			return r
		}()},
		{name: "056_amc_with_scm1_exact_len4", rule: func() Ruleset {
			r := baseRule(4, 4, "01abcdef")
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(4, "01abcdef")}
			r.AtMostConstraints = []IterationConstraint{amc(1, "01")}
			return r
		}()},
		{name: "057_amc_overlapping_caps_exact_len4", rule: func() Ruleset {
			r := baseRule(4, 4, "abcdef")
			r.AtLeastConstraints = []IterationConstraint{alc(4, "abcdef")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "abc"), amc(2, "cde")}
			return r
		}()},
		{name: "058_amc_ban_ambiguous_exact_len5", rule: func() Ruleset {
			r := baseRule(5, 5, "01IOabcdegl")
			r.AtLeastConstraints = []IterationConstraint{alc(5, "01IOabcdegl")}
			r.AtMostConstraints = []IterationConstraint{amc(0, "01IOl")}
			return r
		}()},
		{name: "059_amc_high_budget_len10", rule: func() Ruleset {
			r := baseRule(10, 10, csAlnum)
			r.AtMostConstraints = []IterationConstraint{amc(10, csDigits)}
			return r
		}()},
		{name: "060_amc_pin_binary_2zeros_2ones", rule: func() Ruleset {
			r := baseRule(4, 4, csBinary)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "0"), alc(2, "1")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "0"), amc(2, "1")}
			return r
		}()},

		// 61-70: Tight-fit & boundary-length rulesets
		{name: "061_single_char_charset_len1", rule: baseRule(1, 1, "X")},
		{name: "062_single_char_charset_len8", rule: baseRule(8, 8, "Z")},
		{name: "063_full_permutation_5chars", rule: func() Ruleset { r := baseRule(5, 5, "abcde"); r.SameCharMax = 1; return r }()},
		{name: "064_exact_2x_each_4chars", rule: func() Ruleset { r := baseRule(8, 8, "abcd"); r.SameCharMax = 2; return r }()},
		{name: "065_exact_3x_each_3chars", rule: func() Ruleset { r := baseRule(9, 9, "xyz"); r.SameCharMax = 3; return r }()},
		{name: "066_base_exceeds_minlen_in_range", rule: func() Ruleset {
			r := baseRule(2, 6, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csDigits)}
			return r
		}()},
		{name: "067_exact_alc_sum_equals_maxlen", rule: func() Ruleset {
			r := baseRule(3, 6, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "068_scm1_exact_len_with_2_alcs", rule: func() Ruleset {
			r := baseRule(6, 6, "ABC123")
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(3, "ABC"), alc(3, "123")}
			return r
		}()},
		{name: "069_min1_max100_default_alnum", rule: baseRule(1, 100, csAlnum)},
		{name: "070_range_10_to_30_with_4class_scm2", rule: func() Ruleset {
			r := baseRule(10, 30, csAlnum+csSafeSymbols)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},

		// 71-80: previousPasswords reuse avoidance
		{name: "071_prev_avoid_1_of_4_digits", rule: baseRule(4, 4, csDigits), prev: []string{"0000", "1111", "1234", "9999"}},
		{name: "072_prev_avoid_binary_len6", rule: baseRule(6, 6, csBinary), prev: []string{"000000", "111111", "010101"}},
		{name: "073_prev_avoid_scm1_len4_abcd", rule: func() Ruleset { r := baseRule(4, 4, "abcd"); r.SameCharMax = 1; return r }(), prev: []string{"abcd", "dcba"}},
		{name: "074_prev_avoid_alc_len8", rule: func() Ruleset {
			r := baseRule(8, 8, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csDigits)}
			return r
		}(), prev: []string{"AB12cdef", "ZZ99aaaa"}},
		{name: "075_prev_avoid_voidpass_default", rule: func() Ruleset {
			r := baseRule(12, 12, csAlnumSymbols)
			r.Reuse = false
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSymbols)}
			return r
		}(), prev: []string{"Aa1!Bb2@Cc3#"}},
		{name: "076_prev_avoid_hex_len16", rule: baseRule(16, 16, csHexLower), prev: []string{"0123456789abcdef", "fedcba9876543210"}},
		{name: "077_prev_avoid_base58_len12", rule: baseRule(12, 12, csBase58), prev: []string{"123456789ABC"}},
		{name: "078_prev_avoid_pin6_scm2", rule: func() Ruleset { r := baseRule(6, 6, csDigits); r.SameCharMax = 2; return r }(), prev: []string{"112233", "445566"}},
		{name: "079_prev_avoid_overlap_alc_len5", rule: func() Ruleset {
			r := baseRule(5, 5, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "cdef")}
			return r
		}(), prev: []string{"ccdef", "abcde"}},
		{name: "080_prev_avoid_symbols_len10", rule: baseRule(10, 10, csSafeSymbols), prev: []string{"!@#$%^&*()"}},

		// 81-90: Real-world site policy profiles
		{name: "081_legacy_bank_10_16_safe_scm2", rule: func() Ruleset {
			r := baseRule(10, 16, csAlnum+csSafeSymbols)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},
		{name: "082_corp_ad_14_3class_scm2", rule: func() Ruleset {
			r := baseRule(14, 14, csAlnum)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "083_aws_style_20_safe_sym", rule: func() Ruleset {
			r := baseRule(20, 20, csAlnum+"!@#$%^&*()_+-=[]{}|'")
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, "!@#$%^&*()_+-=[]{}|'")}
			return r
		}()},
		{name: "084_wifi_wpa_24_readable", rule: func() Ruleset {
			r := baseRule(24, 24, csReadable)
			r.SameCharMax = 3
			r.AtLeastConstraints = []IterationConstraint{alc(2, "23456789")}
			return r
		}()},
		{name: "085_pin_6_scm2", rule: func() Ruleset { r := baseRule(6, 6, csDigits); r.SameCharMax = 2; return r }()},
		{name: "086_pin_8_scm2_alc_nonzero", rule: func() Ruleset {
			r := baseRule(8, 8, csDigits)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, "123456789")}
			return r
		}()},
		{name: "087_base58_22_token_scm2", rule: func() Ruleset {
			r := baseRule(22, 22, csBase58)
			r.SameCharMax = 2
			return r
		}()},
		{name: "088_urlsafe_32_with_dash_underscore", rule: func() Ruleset {
			r := baseRule(32, 32, csURLSafe)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "-_"), alc(2, csDigits)}
			return r
		}()},
		{name: "089_strong_24_4class_scm3", rule: func() Ruleset {
			r := baseRule(24, 24, csAlnumSymbols)
			r.SameCharMax = 3
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSymbols)}
			return r
		}()},
		{name: "090_legacy_8_char_strict_4class", rule: func() Ruleset {
			r := baseRule(8, 8, csAlnum+"!@#$%")
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, "!@#$%")}
			return r
		}()},

		// 91-100: Unicode, symbols-only, Optional, multi-constraint stress combos
		{name: "091_unicode_greek_12_scm1", rule: func() Ruleset {
			r := baseRule(12, 12, csGreek)
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(2, "αβγδε")}
			return r
		}()},
		{name: "092_unicode_accented_10_scm2", rule: func() Ruleset {
			r := baseRule(10, 10, csAccented+csDigits)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, "áéíóú"), alc(2, csDigits)}
			return r
		}()},
		{name: "093_symbols_only_16_scm2", rule: func() Ruleset {
			r := baseRule(16, 16, csSymbols)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, "!@#$%"), alc(2, "()[]{}")}
			return r
		}()},
		{name: "094_optional_true_12_alnum", rule: func() Ruleset {
			r := baseRule(12, 12, csAlnum)
			r.Optional = true
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csDigits)}
			return r
		}()},
		{name: "095_five_disjoint_alcs_len15", rule: func() Ruleset {
			r := baseRule(15, 15, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{
				alc(1, "ABCDEFGHIJKLM"),
				alc(1, "NOPQRSTUVWXYZ"),
				alc(1, "abcdefghijklm"),
				alc(1, "0123456789"),
				alc(1, csSafeSymbols),
			}
			return r
		}()},
		{name: "096_four_alcs_scm1_exact_len8", rule: func() Ruleset {
			r := baseRule(8, 8, "ABCDabcd0123!@#$")
			r.SameCharMax = 1
			r.AtLeastConstraints = []IterationConstraint{alc(2, "ABCD"), alc(2, "abcd"), alc(2, "0123"), alc(2, "!@#$")}
			return r
		}()},
		{name: "097_binary_exact_3zeros_5ones", rule: func() Ruleset {
			r := baseRule(8, 8, csBinary)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0"), alc(5, "1")}
			r.AtMostConstraints = []IterationConstraint{amc(3, "0"), amc(5, "1")}
			return r
		}()},
		{name: "098_octal_12_scm2_alc_high_low", rule: func() Ruleset {
			r := baseRule(12, 12, csOctal)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0123"), alc(3, "4567")}
			return r
		}()},
		{name: "099_base36_18_3alcs_scm2", rule: func() Ruleset {
			r := baseRule(18, 18, csLower+csDigits)
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, csVowels), alc(2, csConsonants), alc(3, csDigits)}
			return r
		}()},
		{name: "100_len48_scm2_4class_ttl_yearly", rule: func() Ruleset {
			r := baseRule(48, 48, csAlnumSymbols)
			r.PasswordTTLIncrement = 1
			r.PasswordTTLUnit = 2
			r.SameCharMax = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSymbols)}
			return r
		}()},
	}

	if len(cases) != 100 {
		t.Fatalf("expected 100 test cases, got %d", len(cases))
	}

	// Verify all 100 ruleset configurations are strictly unique.
	seen := make(map[string]string, len(cases))
	for _, tc := range cases {
		raw, err := json.Marshal(struct {
			Rule Ruleset
			Prev []string
		}{tc.rule, tc.prev})
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.name, err)
		}
		key := string(raw)
		if prevName, dup := seen[key]; dup {
			t.Fatalf("duplicate ruleset between %s and %s", prevName, tc.name)
		}
		seen[key] = tc.name
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRuleset(tc.rule); err != nil {
				t.Fatalf("ValidateRuleset failed: %v", err)
			}

			pw, err := Generate(tc.rule, tc.prev)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}

			report, err := ValidatePassword(pw, tc.rule, tc.prev)
			if err != nil {
				t.Fatalf("ValidatePassword error: %v", err)
			}

			if !report.IsValid || !report.MinLength || !report.MaxLength || !report.SameCharMax || !report.Charset || !report.PrevPasswords {
				t.Fatalf("generated password %q failed validation report: %+v", pw, report)
			}
			for i, ok := range report.AtMostConstraints {
				if !ok {
					t.Fatalf("generated password %q violated AtMostConstraints[%d]", pw, i)
				}
			}
			for i, ok := range report.AtLeastConstraints {
				if !ok {
					t.Fatalf("generated password %q violated AtLeastConstraints[%d]", pw, i)
				}
			}

			// Independent check of rune length and previous password exclusion.
			n := utf8.RuneCountInString(pw)
			if n < tc.rule.MinLength || n > tc.rule.MaxLength {
				t.Fatalf("length %d out of bounds [%d, %d]", n, tc.rule.MinLength, tc.rule.MaxLength)
			}
			if slices.Contains(tc.prev, pw) {
				t.Fatalf("generated password %q collided with previousPasswords", pw)
			}
		})
	}
}
