package extimport

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/ruleset"
)

type imcryptConstraint struct {
	Type       string `json:"type"`
	Iterations int    `json:"iterations"`
	Charset    string `json:"charset"`
}

type imcryptRuleset struct {
	Optional             bool                `json:"optional"`
	MinLength            int                 `json:"minLength"`
	MaxLength            int                 `json:"maxLength"`
	PasswordTTLIncrement int                 `json:"passwordTTLIncrement"`
	PasswordTTLUnit      int                 `json:"passwordTTLUnit"`
	Reuse                bool                `json:"reuse"`
	Charset              string              `json:"charset"`
	SameCharMax          int                 `json:"sameCharMax"`
	AtMostConstraints    []imcryptConstraint `json:"atMostConstraints"`
	AtLeastConstraints   []imcryptConstraint `json:"atLeastConstraints"`
}

type imcryptItem struct {
	Type            string         `json:"type"`
	Title           string         `json:"title"`
	Email           string         `json:"email"`
	Username        string         `json:"username"`
	Password        string         `json:"password"`
	Websites        []string       `json:"websites"`
	TwoFactorSecret string         `json:"twoFactorSecret"`
	Notes           string         `json:"notes"`
	Ruleset         imcryptRuleset `json:"ruleset"`
}

type imcryptGroup struct {
	Name  string   `json:"name"`
	Items []string `json:"items"`
}

func isImcryptCSV(headers []string) bool {
	has := make(map[string]bool, len(headers))
	for _, h := range headers {
		has[canonicalHeader(h)] = true
	}
	return has["recordtype"] && has["websitesjson"] && has["recordjson"]
}

func parseImcryptCSV(r *csv.Reader, headers []string) (*ParseResult, error) {
	cols := make(map[string]int, len(headers))
	for i, h := range headers {
		cols[canonicalHeader(h)] = i
	}
	col := func(row []string, name string) string {
		idx, ok := cols[name]
		if !ok || idx < 0 || idx >= len(row) {
			return ""
		}
		return row[idx]
	}

	type parsedItem struct {
		id  string
		rec rawRecord
	}
	var items []parsedItem
	itemGroups := make(map[string][]string)

	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, UnsupportedFormatError()
		}

		recType := strings.ToLower(strings.TrimSpace(col(row, "recordtype")))
		switch recType {
		case "settings", "":
			continue

		case "group":
			var grp imcryptGroup
			if rawJSON := strings.TrimSpace(col(row, "recordjson")); rawJSON != "" {
				_ = json.Unmarshal([]byte(rawJSON), &grp)
			}
			if grp.Name == "" {
				grp.Name = strings.TrimSpace(col(row, "name"))
			}
			if len(grp.Items) == 0 {
				if rawIDs := strings.TrimSpace(col(row, "groupitemidsjson")); rawIDs != "" {
					_ = json.Unmarshal([]byte(rawIDs), &grp.Items)
				}
			}
			gname := strings.TrimSpace(grp.Name)
			if gname != "" {
				for _, itemID := range grp.Items {
					if itemID != "" {
						itemGroups[itemID] = append(itemGroups[itemID], gname)
					}
				}
			}

		case "item":
			var it imcryptItem
			loadedJSON := false
			if rawJSON := strings.TrimSpace(col(row, "recordjson")); rawJSON != "" {
				if err := json.Unmarshal([]byte(rawJSON), &it); err == nil {
					loadedJSON = true
				}
			}
			if !loadedJSON {
				it.Type = col(row, "type")
				it.Title = col(row, "title")
				it.Email = col(row, "email")
				it.Username = col(row, "username")
				it.Password = col(row, "password")
				it.TwoFactorSecret = col(row, "twofactorsecret")
				it.Notes = col(row, "notes")
				if rawSites := strings.TrimSpace(col(row, "websitesjson")); rawSites != "" {
					_ = json.Unmarshal([]byte(rawSites), &it.Websites)
				}
				if rawRS := strings.TrimSpace(col(row, "rulesetjson")); rawRS != "" {
					_ = json.Unmarshal([]byte(rawRS), &it.Ruleset)
				}
			}

			rec := rawRecord{
				URLs:     it.Websites,
				Name:     it.Title,
				Username: it.Username,
				Email:    it.Email,
				Password: it.Password,
				Note:     it.Notes,
				TOTP:     it.TwoFactorSecret,
			}
			t := strings.ToUpper(strings.TrimSpace(it.Type))
			if t != "" && t != "LOGIN" {
				rec.NonLogin = true
			} else {
				vpRule, expires, rsErr := convertImcryptRuleset(it.Ruleset)
				rec.Expires = expires
				rec.Ruleset = vpRule
				rec.RulesetErr = rsErr
			}
			items = append(items, parsedItem{
				id:  strings.TrimSpace(col(row, "id")),
				rec: rec,
			})
		}
	}

	records := make([]rawRecord, 0, len(items))
	for _, pi := range items {
		if !pi.rec.NonLogin && pi.id != "" {
			if groups := itemGroups[pi.id]; len(groups) > 0 {
				label := "Group: "
				if len(groups) > 1 {
					label = "Groups: "
				}
				pi.rec.ExtraNotes = append(pi.rec.ExtraNotes, label+strings.Join(groups, ", "))
			}
		}
		records = append(records, pi.rec)
	}

	return finalizeRecords("Imcrypt", records), nil
}

func convertImcryptRuleset(src imcryptRuleset) (*ruleset.Ruleset, string, string) {
	expires := formatImcryptTTL(src.PasswordTTLIncrement, src.PasswordTTLUnit)

	cleanCharset := ruleset.DedupeString(src.Charset)
	if cleanCharset == "" || (src.MinLength <= 0 && src.MaxLength <= 0) {
		return nil, expires, ""
	}

	// Skip Imcrypt's untouched stock optional default (12 chars, full printable ASCII, no constraints).
	if src.Optional && src.MinLength == 12 && src.MaxLength == 12 &&
		sameRuneSet(cleanCharset, ruleset.PresetAlnumSymbols) &&
		src.SameCharMax == 0 && len(src.AtLeastConstraints) == 0 && len(src.AtMostConstraints) == 0 {
		return nil, expires, ""
	}

	length := src.MinLength
	switch {
	case src.MinLength > 0 && src.MaxLength > 0:
		if src.MinLength > src.MaxLength {
			return nil, expires, "Invalid Imcrypt ruleset"
		}
		length = src.MinLength
		if src.MinLength < src.MaxLength && length < 12 {
			length = min(12, src.MaxLength)
		}
	case src.MaxLength > 0:
		length = src.MaxLength
	}

	var atLeast []ruleset.IterationConstraint
	alcTotal := 0
	for _, c := range src.AtLeastConstraints {
		cs := ruleset.DedupeString(c.Charset)
		if c.Iterations > 0 && cs != "" {
			atLeast = append(atLeast, ruleset.IterationConstraint{
				Type:       "ALC",
				Iterations: c.Iterations,
				Charset:    cs,
			})
			alcTotal += c.Iterations
		}
	}
	if src.MaxLength > 0 && alcTotal > length && alcTotal <= src.MaxLength {
		length = alcTotal
	}

	var atMost []ruleset.IterationConstraint
	for _, c := range src.AtMostConstraints {
		cs := ruleset.DedupeString(c.Charset)
		if c.Iterations >= 0 && cs != "" {
			atMost = append(atMost, ruleset.IterationConstraint{
				Type:       "AMC",
				Iterations: c.Iterations,
				Charset:    cs,
			})
		}
	}

	var scm []ruleset.IterationConstraint
	if src.SameCharMax > 0 {
		scm = append(scm, ruleset.IterationConstraint{
			Type:       "SCM",
			Iterations: src.SameCharMax,
			Charset:    cleanCharset,
		})
	}

	vpRule := ruleset.Ruleset{
		Length:                 length,
		PasswordTTLIncrement:   src.PasswordTTLIncrement,
		PasswordTTLUnit:        src.PasswordTTLUnit,
		Charset:                cleanCharset,
		SameCharMaxConstraints: scm,
		AtLeastConstraints:     atLeast,
		AtMostConstraints:      atMost,
	}

	if err := ruleset.ValidateRuleset(vpRule); err != nil {
		return nil, expires, "Invalid Imcrypt ruleset"
	}
	if err := ruleset.CheckSatisfiable(vpRule); err != nil {
		return nil, expires, "Unsatisfiable Imcrypt ruleset"
	}

	// If identical to VoidPass's built-in default ruleset, bind to default ("").
	if vpRule.CanonicalString() == ruleset.DefaultRuleset().CanonicalString() {
		return nil, expires, ""
	}
	return &vpRule, expires, ""
}

func formatImcryptTTL(inc, unit int) string {
	if inc <= 0 {
		return ""
	}
	var suffix string
	switch unit {
	case 0:
		suffix = "d"
	case 1:
		suffix = "mo"
	case 2:
		suffix = "y"
	default:
		return ""
	}
	raw := fmt.Sprintf("%d%s", inc, suffix)
	sp, err := duration.Parse(raw)
	if err != nil {
		return ""
	}
	return sp.String()
}

func sameRuneSet(a, b string) bool {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) != len(rb) {
		return false
	}
	sort.Slice(ra, func(i, j int) bool { return ra[i] < ra[j] })
	sort.Slice(rb, func(i, j int) bool { return rb[i] < rb[j] })
	for i := range ra {
		if ra[i] != rb[i] {
			return false
		}
	}
	return true
}
