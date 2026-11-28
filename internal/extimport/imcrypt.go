package extimport

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
)

type imcryptItem struct {
	Type            string   `json:"type"`
	Title           string   `json:"title"`
	Email           string   `json:"email"`
	Username        string   `json:"username"`
	Password        string   `json:"password"`
	Websites        []string `json:"websites"`
	TwoFactorSecret string   `json:"twoFactorSecret"`
	Notes           string   `json:"notes"`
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
