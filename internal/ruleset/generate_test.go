package ruleset

import (
	"encoding/json"
	"slices"
	"testing"
	"unicode/utf8"
)

const (
	csUpper        = PresetUpper
	csLower        = PresetLower
	csDigits       = PresetNumeric
	csAlpha        = PresetAlpha
	csAlnum        = PresetAlnum
	csSymbols      = PresetSymbols
	csAlnumSymbols = PresetAlnumSymbols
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

func scm(n int, cs string) IterationConstraint {
	return IterationConstraint{Type: "SCM", Iterations: n, Charset: cs}
}

func withSCM(r Ruleset, n int) Ruleset {
	r.SameCharMaxConstraints = append(r.SameCharMaxConstraints, scm(n, r.Charset))
	return r
}

func baseRule(length int, cs string) Ruleset {
	return Ruleset{
		Length:               length,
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
		// 1-10: Exact lengths & base charset presets
		{name: "001_exact_1_digit", rule: baseRule(1, csDigits)},
		{name: "002_exact_4_numeric", rule: baseRule(4, csDigits)},
		{name: "003_exact_8_lower", rule: baseRule(8, csLower)},
		{name: "004_exact_12_upper", rule: baseRule(12, csUpper)},
		{name: "005_exact_16_alpha", rule: baseRule(16, csAlpha)},
		{name: "006_exact_20_alnum", rule: baseRule(20, csAlnum)},
		{name: "007_exact_24_alnum_symbols", rule: baseRule(24, csAlnumSymbols)},
		{name: "008_exact_32_hex_lower", rule: baseRule(32, csHexLower)},
		{name: "009_exact_14_alnum_symbols", rule: baseRule(14, csAlnumSymbols)},
		{name: "010_exact_64_urlsafe", rule: baseRule(64, csURLSafe)},

		// 11-20: SameCharMax (SCM) combinations
		{name: "011_scm1_len4_digits", rule: withSCM(baseRule(4, csDigits), 1)},
		{name: "012_scm1_len10_all_digits", rule: withSCM(baseRule(10, csDigits), 1)},
		{name: "013_scm1_len16_hex_upper", rule: withSCM(baseRule(16, csHexUpper), 1)},
		{name: "014_scm1_len26_all_upper", rule: withSCM(baseRule(26, csUpper), 1)},
		{name: "015_scm1_len32_base32", rule: withSCM(baseRule(32, csBase32), 1)},
		{name: "016_scm1_len52_all_alpha", rule: withSCM(baseRule(52, csAlpha), 1)},
		{name: "017_scm2_len4_binary", rule: withSCM(baseRule(4, csBinary), 2)},
		{name: "018_scm2_len16_octal", rule: withSCM(baseRule(16, csOctal), 2)},
		{name: "019_scm3_len24_digits", rule: withSCM(baseRule(24, csDigits), 3)},
		{name: "020_scm2_len18_alnum", rule: withSCM(baseRule(18, csAlnum), 2)},

		// 21-30: Single AtLeastConstraint (ALC)
		{name: "021_alc_1_upper_len12", rule: func() Ruleset { r := baseRule(12, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper)}; return r }()},
		{name: "022_alc_2_digits_len10", rule: func() Ruleset { r := baseRule(10, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(2, csDigits)}; return r }()},
		{name: "023_alc_3_digits_len12", rule: func() Ruleset { r := baseRule(12, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(3, csDigits)}; return r }()},
		{name: "024_alc_2_safe_symbols_len14", rule: func() Ruleset {
			r := baseRule(14, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "025_alc_1_lower_len8", rule: func() Ruleset { r := baseRule(8, csAlpha); r.AtLeastConstraints = []IterationConstraint{alc(1, csLower)}; return r }()},
		{name: "026_alc_3_hex_letters_len16", rule: func() Ruleset { r := baseRule(16, csHexLower); r.AtLeastConstraints = []IterationConstraint{alc(3, "abcdef")}; return r }()},
		{name: "027_alc_4_vowels_len12", rule: func() Ruleset { r := baseRule(12, csLower); r.AtLeastConstraints = []IterationConstraint{alc(4, csVowels)}; return r }()},
		{name: "028_alc_2_custom_punct_len16", rule: func() Ruleset { r := baseRule(16, csAlnumSymbols); r.AtLeastConstraints = []IterationConstraint{alc(2, "!@#?")}; return r }()},
		{name: "029_alc_3_short_upper_len9", rule: func() Ruleset { r := baseRule(9, csAlnum); r.AtLeastConstraints = []IterationConstraint{alc(3, "ABCDEF")}; return r }()},
		{name: "030_alc_2_greek_len10", rule: func() Ruleset { r := baseRule(10, csAlnum+csGreek); r.AtLeastConstraints = []IterationConstraint{alc(2, "αβγδε")}; return r }()},

		// 31-40: Multi-ALC disjoint character classes
		{name: "031_voidpass_default_12_4class", rule: DefaultRuleset()},
		{name: "032_len16_2each_4class", rule: func() Ruleset {
			r := baseRule(16, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "033_len20_upper_lower_2dig_1sym", rule: func() Ruleset {
			r := baseRule(20, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(2, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},
		{name: "034_len4_exact_4class", rule: func() Ruleset {
			r := baseRule(4, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSymbols)}
			return r
		}()},
		{name: "035_len8_exact_2each_4class", rule: func() Ruleset {
			r := baseRule(8, csAlnum+csSafeSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSafeSymbols)}
			return r
		}()},
		{name: "036_len10_3class_alnum", rule: func() Ruleset {
			r := baseRule(10, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "037_len18_readable_3class", rule: func() Ruleset {
			r := baseRule(18, csReadable)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "ABCDEFGHJKLMNPQRSTUVWXYZ"), alc(2, "abcdefghijkmnopqrstuvwxyz"), alc(2, "23456789")}
			return r
		}()},
		{name: "038_len12_hex_digits_and_letters", rule: func() Ruleset {
			r := baseRule(12, csHexUpper)
			r.AtLeastConstraints = []IterationConstraint{alc(3, csDigits), alc(3, "ABCDEF")}
			return r
		}()},
		{name: "039_len14_vowels_and_consonants", rule: func() Ruleset {
			r := baseRule(14, csLower)
			r.AtLeastConstraints = []IterationConstraint{alc(3, csVowels), alc(2, csConsonants)}
			return r
		}()},
		{name: "040_len15_base32_alpha_and_digits", rule: func() Ruleset {
			r := baseRule(15, csBase32)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(3, "234567")}
			return r
		}()},

		// 41-50: Overlapping ALCs (exercises minimal-union overlap solving)
		{name: "041_overlap_2sets_exact_len2", rule: func() Ruleset {
			r := baseRule(2, "abcdefghi")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcdef"), alc(2, "defghi")}
			return r
		}()},
		{name: "042_overlap_3sets_exact_len2", rule: func() Ruleset {
			r := baseRule(2, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "cdef"), alc(2, "cdgh")}
			return r
		}()},
		{name: "043_overlap_subset_vowels_in_lower", rule: func() Ruleset {
			r := baseRule(6, csLower)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csVowels), alc(2, "aeiouxyz")}
			return r
		}()},
		{name: "044_overlap_digits_in_hex_exact_len3", rule: func() Ruleset {
			r := baseRule(3, csHexLower)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0123456789"), alc(2, "012345abcdef")}
			return r
		}()},
		{name: "045_overlap_with_scm1_exact_len3", rule: func() Ruleset {
			r := withSCM(baseRule(3, "abcdef"), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "bcde"), alc(2, "cdef")}
			return r
		}()},
		{name: "046_overlap_with_scm2_len6", rule: func() Ruleset {
			r := withSCM(baseRule(6, "0123456789ab"), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "012345"), alc(3, "345678")}
			return r
		}()},
		{name: "047_overlap_single_intersection_len1", rule: func() Ruleset {
			r := baseRule(1, "abcde")
			r.AtLeastConstraints = []IterationConstraint{alc(1, "abc"), alc(1, "cde")}
			return r
		}()},
		{name: "048_overlap_len7_with_slack", rule: func() Ruleset {
			r := baseRule(7, "abcdefghij")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcde"), alc(2, "defgh")}
			return r
		}()},
		{name: "049_overlap_symbols_and_safe", rule: func() Ruleset {
			r := baseRule(12, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csSafeSymbols), alc(2, "!@#$%?")}
			return r
		}()},
		{name: "050_overlap_chain_4_alcs_len5", rule: func() Ruleset {
			r := withSCM(baseRule(5, "abcdefgh"), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abc"), alc(2, "bcd"), alc(2, "cde"), alc(2, "def")}
			return r
		}()},

		// 51-60: AtMostConstraints (AMC) including bans and fill-phase caps
		{name: "051_amc_ban_0_with_fill_len12", rule: func() Ruleset {
			r := baseRule(12, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits)}
			r.AtMostConstraints = []IterationConstraint{amc(0, "\"'<>\\`")}
			return r
		}()},
		{name: "052_amc_ban_vowels_len10", rule: func() Ruleset {
			r := baseRule(10, csLower)
			r.AtMostConstraints = []IterationConstraint{amc(0, csVowels)}
			return r
		}()},
		{name: "053_amc_cap1_digits_with_fill_len12", rule: func() Ruleset {
			r := baseRule(12, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csDigits), alc(2, csUpper)}
			r.AtMostConstraints = []IterationConstraint{amc(1, csDigits)}
			return r
		}()},
		{name: "054_amc_exact_count_2_digits_len10", rule: func() Ruleset {
			r := baseRule(10, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csDigits)}
			r.AtMostConstraints = []IterationConstraint{amc(2, csDigits)}
			return r
		}()},
		{name: "055_amc_two_caps_len14", rule: func() Ruleset {
			r := baseRule(14, csAlnumSymbols)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(1, csDigits), alc(1, csSymbols)}
			r.AtMostConstraints = []IterationConstraint{amc(2, csDigits), amc(2, csSymbols)}
			return r
		}()},
		{name: "056_amc_with_scm1_unsorted_alc_len4", rule: func() Ruleset {
			r := withSCM(baseRule(4, "abcdef01"), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(4, "abcdef01")}
			r.AtMostConstraints = []IterationConstraint{amc(1, "01")}
			return r
		}()},
		{name: "057_amc_overlapping_caps_exact_len4", rule: func() Ruleset {
			r := baseRule(4, "abcdef")
			r.AtLeastConstraints = []IterationConstraint{alc(4, "abcdef")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "abc"), amc(2, "cde")}
			return r
		}()},
		{name: "058_amc_ban_ambiguous_unsorted_len12", rule: func() Ruleset {
			r := baseRule(12, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "O0l1Iabcde")}
			r.AtMostConstraints = []IterationConstraint{amc(0, "O0l1I")}
			return r
		}()},
		{name: "059_amc_cap3_symbols_len16", rule: func() Ruleset {
			r := baseRule(16, csAlnumSymbols)
			r.AtMostConstraints = []IterationConstraint{amc(3, csSymbols)}
			return r
		}()},
		{name: "060_amc_pin_binary_2zeros_2ones", rule: func() Ruleset {
			r := baseRule(4, csBinary)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "0"), alc(2, "1")}
			r.AtMostConstraints = []IterationConstraint{amc(2, "0"), amc(2, "1")}
			return r
		}()},

		// 61-70: Tight-fit & boundary-length rulesets
		{name: "061_single_char_charset_len1", rule: baseRule(1, "X")},
		{name: "062_single_char_charset_len8", rule: baseRule(8, "Z")},
		{name: "063_full_permutation_5chars", rule: withSCM(baseRule(5, "abcde"), 1)},
		{name: "064_exact_2x_each_4chars", rule: withSCM(baseRule(8, "abcd"), 2)},
		{name: "065_exact_3x_each_3chars", rule: withSCM(baseRule(9, "xyz"), 3)},
		{name: "066_exact_len5_with_4_alcs_slack1", rule: func() Ruleset {
			r := baseRule(5, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csDigits)}
			return r
		}()},
		{name: "067_exact_alc_sum_equals_len6", rule: func() Ruleset {
			r := baseRule(6, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "068_scm1_exact_len_with_2_alcs", rule: func() Ruleset {
			r := withSCM(baseRule(6, "ABC123"), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "ABC"), alc(3, "123")}
			return r
		}()},
		{name: "069_len100_alnum", rule: baseRule(100, csAlnum)},
		{name: "070_len28_4class_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(28, csAlnum+csSafeSymbols), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},

		// 71-80: previousPasswords reuse avoidance
		{name: "071_prev_avoid_1_of_4_digits", rule: baseRule(4, csDigits), prev: []string{"0000", "1111", "1234", "9999"}},
		{name: "072_prev_avoid_binary_len6", rule: baseRule(6, csBinary), prev: []string{"000000", "111111", "010101"}},
		{name: "073_prev_avoid_scm1_len4_abcd", rule: withSCM(baseRule(4, "abcd"), 1), prev: []string{"abcd", "dcba"}},
		{name: "074_prev_avoid_alc_len8", rule: func() Ruleset {
			r := baseRule(8, csAlnum)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csDigits)}
			return r
		}(), prev: []string{"AB12cdef", "ZZ99aaaa"}},
		{name: "075_prev_avoid_voidpass_default", rule: DefaultRuleset(), prev: []string{"Aa1!Bb2@Cc3#"}},
		{name: "076_prev_avoid_hex_len16", rule: baseRule(16, csHexLower), prev: []string{"0123456789abcdef", "fedcba9876543210"}},
		{name: "077_prev_avoid_base58_len12", rule: baseRule(12, csBase58), prev: []string{"123456789ABC"}},
		{name: "078_prev_avoid_pin6_scm2", rule: withSCM(baseRule(6, csDigits), 2), prev: []string{"112233", "445566"}},
		{name: "079_prev_avoid_overlap_alc_len5", rule: func() Ruleset {
			r := baseRule(5, "abcdefgh")
			r.AtLeastConstraints = []IterationConstraint{alc(2, "abcd"), alc(2, "cdef")}
			return r
		}(), prev: []string{"ccdef", "abcde"}},
		{name: "080_prev_avoid_symbols_len10", rule: baseRule(10, csSafeSymbols), prev: []string{"!@#$%^&*()"}},

		// 81-90: Real-world site policy profiles
		{name: "081_legacy_bank_16_safe_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(16, csAlnum+csSafeSymbols), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, csSafeSymbols)}
			return r
		}()},
		{name: "082_corp_ad_14_3class_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(14, csAlnum), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits)}
			return r
		}()},
		{name: "083_aws_style_20_safe_sym", rule: func() Ruleset {
			r := baseRule(20, csAlnum+"!@#$%^&*()_+-=[]{}|'")
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, "!@#$%^&*()_+-=[]{}|'")}
			return r
		}()},
		{name: "084_wifi_wpa_24_readable", rule: func() Ruleset {
			r := withSCM(baseRule(24, csReadable), 3)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "23456789")}
			return r
		}()},
		{name: "085_pin_6_scm2", rule: withSCM(baseRule(6, csDigits), 2)},
		{name: "086_pin_8_scm2_alc_nonzero", rule: func() Ruleset {
			r := withSCM(baseRule(8, csDigits), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "123456789")}
			return r
		}()},
		{name: "087_base58_22_token_scm2", rule: withSCM(baseRule(22, csBase58), 2)},
		{name: "088_urlsafe_32_with_dash_underscore", rule: func() Ruleset {
			r := baseRule(32, csURLSafe)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "-_"), alc(2, csDigits)}
			return r
		}()},
		{name: "089_strong_24_4class_scm3", rule: func() Ruleset {
			r := withSCM(baseRule(24, csAlnumSymbols), 3)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSymbols)}
			return r
		}()},
		{name: "090_legacy_8_char_strict_4class", rule: func() Ruleset {
			r := withSCM(baseRule(8, csAlnum+"!@#$%"), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csLower), alc(1, csDigits), alc(1, "!@#$%")}
			return r
		}()},

		// 91-100: Unicode, symbols-only, Optional, multi-constraint stress combos
		{name: "091_unicode_greek_12_scm1", rule: func() Ruleset {
			r := withSCM(baseRule(12, csGreek), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "αβγδε")}
			return r
		}()},
		{name: "092_unicode_accented_10_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(10, csAccented+csDigits), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "áéíóú"), alc(2, csDigits)}
			return r
		}()},
		{name: "093_symbols_only_16_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(16, csSymbols), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "!@#$%"), alc(2, "()[]{}")}
			return r
		}()},
		{name: "094_optional_true_12_alnum", rule: func() Ruleset {
			r := baseRule(12, csAlnum)
			r.Optional = true
			r.AtLeastConstraints = []IterationConstraint{alc(1, csUpper), alc(1, csDigits)}
			return r
		}()},
		{name: "095_five_disjoint_alcs_len15", rule: func() Ruleset {
			r := baseRule(15, csAlnum+csSafeSymbols)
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
			r := withSCM(baseRule(8, "ABCDabcd0123!@#$"), 1)
			r.AtLeastConstraints = []IterationConstraint{alc(2, "ABCD"), alc(2, "abcd"), alc(2, "0123"), alc(2, "!@#$")}
			return r
		}()},
		{name: "097_binary_exact_3zeros_5ones", rule: func() Ruleset {
			r := baseRule(8, csBinary)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0"), alc(5, "1")}
			r.AtMostConstraints = []IterationConstraint{amc(3, "0"), amc(5, "1")}
			return r
		}()},
		{name: "098_octal_12_scm2_alc_high_low", rule: func() Ruleset {
			r := withSCM(baseRule(12, csOctal), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(3, "0123"), alc(3, "4567")}
			return r
		}()},
		{name: "099_base36_18_3alcs_scm2", rule: func() Ruleset {
			r := withSCM(baseRule(18, csLower+csDigits), 2)
			r.AtLeastConstraints = []IterationConstraint{alc(2, csVowels), alc(2, csConsonants), alc(3, csDigits)}
			return r
		}()},
		{name: "100_len48_scm2_4class_ttl_yearly", rule: func() Ruleset {
			r := withSCM(baseRule(48, csAlnumSymbols), 2)
			r.PasswordTTLIncrement = 1
			r.PasswordTTLUnit = 2
			r.AtLeastConstraints = []IterationConstraint{alc(2, csUpper), alc(2, csLower), alc(2, csDigits), alc(2, csSymbols)}
			return r
		}()},
	}

	if len(cases) != 100 {
		t.Fatalf("expected 100 test cases, got %d", len(cases))
	}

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

			if !report.IsValid || !report.Length || !report.Charset || !report.PrevPasswords {
				t.Fatalf("generated password %q failed validation report: %+v", pw, report)
			}
			for i, ok := range report.SameCharMaxConstraints {
				if !ok {
					t.Fatalf("generated password %q violated SameCharMaxConstraints[%d]", pw, i)
				}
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

			if n := utf8.RuneCountInString(pw); n != tc.rule.Length {
				t.Fatalf("length %d != expected %d", n, tc.rule.Length)
			}
			if slices.Contains(tc.prev, pw) {
				t.Fatalf("generated password %q collided with previousPasswords", pw)
			}
		})
	}
}

func TestBugFixRegressions(t *testing.T) {
	t.Run("bug1_amc_budget_does_not_starve_other_runes", func(t *testing.T) {
		// Hits AMC=1 on digits immediately, must still fill remaining 19 chars from letters.
		r := baseRule(20, csAlnum)
		r.AtLeastConstraints = []IterationConstraint{alc(1, csDigits)}
		r.AtMostConstraints = []IterationConstraint{amc(1, csDigits)}
		for range 20 {
			pw, err := Generate(r, nil)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			rep, _ := ValidatePassword(pw, r, nil)
			if !rep.IsValid {
				t.Fatalf("invalid password %q: %+v", pw, rep)
			}
		}
	})

	t.Run("bug1_amc_zero_ban_with_free_fill", func(t *testing.T) {
		// AMC=0 ban must not starve remaining allowed characters during fill.
		r := baseRule(16, csAlnumSymbols)
		r.AtMostConstraints = []IterationConstraint{amc(0, csSymbols)}
		pw, err := Generate(r, nil)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		rep, _ := ValidatePassword(pw, r, nil)
		if !rep.IsValid {
			t.Fatalf("invalid password %q: %+v", pw, rep)
		}
	})

	t.Run("bug2_unsorted_alc_charset_does_not_corrupt_backtracking", func(t *testing.T) {
		// Original Imcrypt failed here because slices.Sort(cur) mutated cur in place.
		r := withSCM(baseRule(4, "abcdef01"), 1)
		r.AtLeastConstraints = []IterationConstraint{alc(4, "abcdef01")}
		r.AtMostConstraints = []IterationConstraint{amc(1, "01")}
		for range 20 {
			pw, err := Generate(r, nil)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			rep, _ := ValidatePassword(pw, r, nil)
			if !rep.IsValid {
				t.Fatalf("invalid password %q: %+v", pw, rep)
			}
		}
	})

	t.Run("bug3_disallowed_rune_in_middle_of_alc_charset_is_skipped", func(t *testing.T) {
		// '!' is disallowed, but 'a' and 'b' after it are allowed and must still be usable.
		r := baseRule(4, "abcd")
		r.AtLeastConstraints = []IterationConstraint{alc(2, "!ab")}
		pw, err := Generate(r, nil)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		rep, _ := ValidatePassword(pw, r, nil)
		if !rep.IsValid {
			t.Fatalf("invalid password %q: %+v", pw, rep)
		}
	})

	t.Run("bug5_validator_dedupes_constraint_charsets", func(t *testing.T) {
		// Duplicate 'a' in ALC/AMC charset must not double-count occurrences of 'a'.
		r := baseRule(4, "abcd")
		r.AtLeastConstraints = []IterationConstraint{alc(2, "aa")}
		r.AtMostConstraints = []IterationConstraint{amc(1, "bb")}

		rep1, _ := ValidatePassword("abcd", r, nil)
		if rep1.AtLeastConstraints[0] {
			t.Fatalf("expected ALC(2, 'aa') to fail on single 'a' in 'abcd'")
		}
		if !rep1.AtMostConstraints[0] {
			t.Fatalf("expected AMC(1, 'bb') to pass on single 'b' in 'abcd'")
		}
	})

	t.Run("bug6_preset_alnum_symbols_has_94_unique_ascii_chars", func(t *testing.T) {
		if len(PresetAlnumSymbols) != 94 || len(DedupeString(PresetAlnumSymbols)) != 94 {
			t.Fatalf("expected 94 unique chars in PresetAlnumSymbols, got len=%d unique=%d",
				len(PresetAlnumSymbols), len(DedupeString(PresetAlnumSymbols)))
		}
	})

	t.Run("impossible_constraints_return_error", func(t *testing.T) {
		impossibles := []Ruleset{
			// ALC exceeds Length
			func() Ruleset { r := baseRule(3, csDigits); r.AtLeastConstraints = []IterationConstraint{alc(4, csDigits)}; return r }(),
			// ALC conflicts with AMC
			func() Ruleset {
				r := baseRule(6, csAlnum)
				r.AtLeastConstraints = []IterationConstraint{alc(3, csDigits)}
				r.AtMostConstraints = []IterationConstraint{amc(2, csDigits)}
				return r
			}(),
			// Length exceeds len(Charset) * SameCharMax
			withSCM(baseRule(5, "abc"), 1),
			// All characters banned by AMC=0
			func() Ruleset { r := baseRule(4, "abc"); r.AtMostConstraints = []IterationConstraint{amc(0, "abc")}; return r }(),
			// ALC charset completely disjoint from allowed Charset
			func() Ruleset { r := baseRule(6, csLower); r.AtLeastConstraints = []IterationConstraint{alc(1, csDigits)}; return r }(),
		}

		for i, r := range impossibles {
			if pw, err := Generate(r, nil); err == nil {
				t.Fatalf("impossible case %d unexpectedly generated %q", i, pw)
			}
		}
	})
}

func TestHighScaleAndDeterminism(t *testing.T) {
	t.Run("heavy_combinatorial_64char_completes_instantly", func(t *testing.T) {
		r := withSCM(baseRule(64, csAlnumSymbols), 3)
		r.AtLeastConstraints = []IterationConstraint{
			alc(20, csUpper), alc(20, csLower), alc(10, csDigits), alc(10, csSymbols),
		}
		r.AtMostConstraints = []IterationConstraint{
			amc(12, csSymbols), amc(0, "\"'<>\\`"),
		}
		for range 20 {
			pw, err := Generate(r, nil)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			rep, _ := ValidatePassword(pw, r, nil)
			if !rep.IsValid {
				t.Fatalf("invalid password %q: %+v", pw, rep)
			}
		}
	})

	t.Run("tight_overlapping_puzzle_forces_exact_dfs_and_passes", func(t *testing.T) {
		// Exact solution requires picking the overlap 'cd' + tight AMC ceilings.
		r := withSCM(baseRule(4, "abcdefgh"), 1)
		r.AtLeastConstraints = []IterationConstraint{
			alc(2, "abcd"), alc(2, "cdef"), alc(2, "cdgh"),
		}
		r.AtMostConstraints = []IterationConstraint{
			amc(1, "ab"), amc(1, "ef"), amc(1, "gh"),
		}
		for range 20 {
			pw, err := Generate(r, nil)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			rep, _ := ValidatePassword(pw, r, nil)
			if !rep.IsValid {
				t.Fatalf("invalid password %q: %+v", pw, rep)
			}
		}
	})

	t.Run("impossible_overlapping_alc_amc_puzzle_rejected_quickly", func(t *testing.T) {
		// Requires >=2 from 'ab' and >=2 from 'bc', length 3, SCM=1 -> needs 'b' plus 'a' and 'c',
		// which conflicts with AMC(0, 'b').
		r := withSCM(baseRule(3, "abcd"), 1)
		r.AtLeastConstraints = []IterationConstraint{alc(2, "ab"), alc(2, "bc")}
		r.AtMostConstraints = []IterationConstraint{amc(0, "b")}
		if pw, err := Generate(r, nil); err == nil {
			t.Fatalf("expected conflict error, got %q", pw)
		}
	})

	t.Run("per_charset_scm_allows_distinct_caps_and_preset_recognition", func(t *testing.T) {
		// Symbols capped at 1 repeat each, digits capped at 2 repeats each, letters uncapped.
		r := baseRule(16, csAlnumSymbols)
		r.SameCharMaxConstraints = []IterationConstraint{
			scm(1, csSymbols),
			scm(2, csDigits),
		}
		r.AtLeastConstraints = []IterationConstraint{
			alc(4, csSymbols),
			alc(4, csDigits),
		}
		for range 30 {
			pw, err := Generate(r, nil)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			rep, _ := ValidatePassword(pw, r, nil)
			if !rep.IsValid {
				t.Fatalf("invalid password %q: %+v", pw, rep)
			}
		}

		// Preset recognition via sorted runes (order-independent and deduped).
		if name, ok := PresetName("987654321000"); !ok || name != "Numbers" {
			t.Fatalf("expected Numbers preset match, got %q (%v)", name, ok)
		}
		if name, ok := PresetName("zyxwvutsrqponmlkjihgfedcba"); !ok || name != "Lowercase letters" {
			t.Fatalf("expected Lowercase letters preset match, got %q (%v)", name, ok)
		}
		if got := DisplayCharset("!@#"); got != "!@#" {
			t.Fatalf("expected custom charset literal '!@#', got %q", got)
		}
	})

	t.Run("deterministic_generation_is_repeatable_and_seed_sensitive", func(t *testing.T) {
		r := DefaultRuleset()
		p1, err := GenerateDeterministic(r, []byte("seed-github.com"), nil)
		if err != nil {
			t.Fatalf("GenerateDeterministic failed: %v", err)
		}
		p2, err := GenerateDeterministic(r, []byte("seed-github.com"), nil)
		if err != nil {
			t.Fatalf("GenerateDeterministic repeat failed: %v", err)
		}
		p3, err := GenerateDeterministic(r, []byte("seed-gitlab.com"), nil)
		if err != nil {
			t.Fatalf("GenerateDeterministic alt seed failed: %v", err)
		}
		if p1 != p2 {
			t.Fatalf("expected identical output for identical seed: %q != %q", p1, p2)
		}
		if p1 == p3 {
			t.Fatalf("expected distinct output for distinct seeds: %q == %q", p1, p3)
		}
		rep, _ := ValidatePassword(p1, r, nil)
		if !rep.IsValid {
			t.Fatalf("deterministic password %q failed validation: %+v", p1, rep)
		}
	})
}
