package extimport

import (
	"bytes"
	"encoding/csv"
	"io"
	"os"
	"strings"
)

func writeBytes(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// canonicalHeader normalizes CSV column headers for alias lookup.
func canonicalHeader(h string) string {
	s := strings.ToLower(strings.TrimSpace(h))
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

var (
	aliasAddress = map[string]bool{
		"url": true, "urls": true, "loginuri": true, "uri": true,
		"website": true, "domain": true, "site": true, "origin": true, "webaddress": true,
	}
	aliasName = map[string]bool{
		"name": true, "title": true, "account": true, "servicename": true,
	}
	aliasUsername = map[string]bool{
		"username": true, "loginusername": true, "loginname": true, "user": true, "login": true,
	}
	aliasEmail = map[string]bool{
		"email": true, "emailaddress": true, "mail": true,
	}
	aliasPassword = map[string]bool{
		"password": true, "loginpassword": true, "pass": true,
	}
	aliasNote = map[string]bool{
		"note": true, "notes": true, "extra": true, "comments": true, "comment": true,
	}
	aliasTOTP = map[string]bool{
		"totp": true, "logintotp": true, "otpauth": true, "otpsecret": true,
		"otp": true, "totpuri": true, "totpsecret": true,
	}
	aliasType = map[string]bool{
		"type": true,
	}
	noisyColumns = map[string]bool{
		"guid": true, "httprealm": true, "formactionorigin": true,
		"timecreated": true, "timelastused": true, "timepasswordchanged": true,
		"createtime": true, "modifytime": true, "reprompt": true,
		"favorite": true, "fav": true, "archived": true, "type": true,
		"id": true, "uuid": true, "itemuuid": true, "folderid": true,
		"organizationid": true, "categoryuuid": true, "state": true,
		"match": true, "vaultid": true, "shareid": true, "creationdate": true,
		"lastmodified": true, "lastused": true, "passwordlastchanged": true,
		"vpfailedreason": true,
	}
)

func detectCSVOrigin(headers []string) string {
	has := make(map[string]bool, len(headers))
	for _, h := range headers {
		has[canonicalHeader(h)] = true
	}
	switch {
	case has["loginuri"] || has["loginusername"] || has["loginpassword"] || has["logintotp"]:
		return "Bitwarden"
	case has["httprealm"] || has["formactionorigin"] || has["timepasswordchanged"]:
		return "Firefox"
	case has["extra"] && has["grouping"]:
		return "LastPass"
	case has["email"] && has["vault"] && has["totp"]:
		return "Proton Pass"
	case has["otpauth"] && (has["archived"] || has["tags"] || has["favorite"]):
		return "1Password"
	case has["otpauth"] && has["title"] && has["url"] && has["username"] && has["password"]:
		return "Apple Passwords / Safari"
	case has["otpsecret"] || has["username2"]:
		return "Dashlane"
	case has["group"] && has["title"] && has["url"] || has["website"] && has["loginname"]:
		return "KeePass / KeePassXC"
	case has["cardholdername"] || has["cardnumber"]:
		return "NordPass"
	case has["url"] && has["username"] && has["password"]:
		return "Chrome / Edge / Brave / Opera"
	default:
		return "CSV"
	}
}

func parseCSV(raw []byte) (*ParseResult, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true

	headers, err := r.Read()
	if err != nil || len(headers) == 0 {
		return nil, UnsupportedFormatError()
	}

	if isImcryptCSV(headers) {
		return parseImcryptCSV(r, headers)
	}

	var (
		idxURL      = -1
		idxName     = -1
		idxUser     = -1
		idxEmail    = -1
		idxPass     = -1
		idxNote     = -1
		idxTOTP     = -1
		idxType     = -1
		idxArchived = -1
		extraCols   []int
		origHeaders = make([]string, len(headers))
	)

	for i, h := range headers {
		origHeaders[i] = strings.TrimSpace(h)
		c := canonicalHeader(h)
		switch {
		case idxURL == -1 && aliasAddress[c]:
			idxURL = i
		case idxName == -1 && aliasName[c]:
			idxName = i
		case idxUser == -1 && aliasUsername[c]:
			idxUser = i
		case idxEmail == -1 && aliasEmail[c]:
			idxEmail = i
		case idxPass == -1 && aliasPassword[c]:
			idxPass = i
		case idxNote == -1 && aliasNote[c]:
			idxNote = i
		case idxTOTP == -1 && aliasTOTP[c]:
			idxTOTP = i
		case idxType == -1 && aliasType[c]:
			idxType = i
		case idxArchived == -1 && c == "archived":
			idxArchived = i
		default:
			if c != "" && !noisyColumns[c] {
				extraCols = append(extraCols, i)
			}
		}
	}

	// Must have at least a URL column and one of password/username/email to be a recognizable password CSV.
	if idxURL == -1 || (idxPass == -1 && idxUser == -1 && idxEmail == -1) {
		return nil, UnsupportedFormatError()
	}

	source := detectCSVOrigin(headers)
	var records []rawRecord

	col := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return row[idx]
	}

	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, UnsupportedFormatError()
		}

		// Skip completely empty lines.
		allEmpty := true
		for _, cell := range row {
			if strings.TrimSpace(cell) != "" {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			continue
		}

		var rec rawRecord
		if u := strings.TrimSpace(col(row, idxURL)); u != "" {
			rec.URLs = []string{u}
		}
		rec.Name = col(row, idxName)
		rec.Username = col(row, idxUser)
		rec.Email = col(row, idxEmail)
		rec.Password = col(row, idxPass)
		rec.Note = col(row, idxNote)
		rec.TOTP = col(row, idxTOTP)

		if idxType != -1 {
			t := strings.ToLower(strings.TrimSpace(col(row, idxType)))
			if t != "" && t != "login" && t != "password" && t != "1" {
				rec.NonLogin = true
			}
		}
		if idxArchived != -1 {
			av := strings.ToLower(strings.TrimSpace(col(row, idxArchived)))
			if av == "true" || av == "1" {
				rec.Archived = true
			}
		}
		if len(rec.URLs) == 1 && (strings.EqualFold(rec.URLs[0], "http://sn") || strings.EqualFold(rec.URLs[0], "https://sn")) {
			rec.NonLogin = true
		}

		for _, ci := range extraCols {
			val := strings.TrimSpace(col(row, ci))
			if val == "" {
				continue
			}
			// Bitwarden CSV packs custom fields as "Key: Value" lines inside a "fields" column.
			if canonicalHeader(origHeaders[ci]) == "fields" {
				for _, line := range strings.Split(strings.ReplaceAll(val, "\r\n", "\n"), "\n") {
					line = strings.TrimSpace(line)
					if line != "" {
						rec.ExtraNotes = append(rec.ExtraNotes, line)
					}
				}
				continue
			}
			rec.ExtraNotes = append(rec.ExtraNotes, origHeaders[ci]+": "+val)
		}

		records = append(records, rec)
	}

	return finalizeRecords(source, records), nil
}
