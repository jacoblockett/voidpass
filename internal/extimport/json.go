package extimport

import (
	"encoding/json"
	"fmt"
	"strings"
)

func parseJSON(raw []byte) (*ParseResult, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, UnsupportedFormatError()
	}

	if _, hasItems := probe["items"]; hasItems {
		if encRaw, hasEnc := probe["encrypted"]; hasEnc {
			var enc bool
			if json.Unmarshal(encRaw, &enc) == nil && enc {
				return nil, fmt.Errorf("encrypted Bitwarden JSON exports are not supported; export unencrypted JSON or CSV instead")
			}
		}
		return parseBitwardenJSON(raw)
	}
	if _, hasVaults := probe["vaults"]; hasVaults {
		return parseProtonPassJSON(raw)
	}
	if _, hasAccounts := probe["accounts"]; hasAccounts {
		return parse1PasswordJSON(raw)
	}

	return nil, UnsupportedFormatError()
}

type bwExport struct {
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Items []struct {
		Type     int    `json:"type"`
		FolderID string `json:"folderId"`
		Name     string `json:"name"`
		Notes    string `json:"notes"`
		Fields   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"fields"`
		Login *struct {
			URIs []struct {
				URI string `json:"uri"`
			} `json:"uris"`
			Username string `json:"username"`
			Password string `json:"password"`
			TOTP     string `json:"totp"`
		} `json:"login"`
	} `json:"items"`
}

func parseBitwardenJSON(raw []byte) (*ParseResult, error) {
	var doc bwExport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, UnsupportedFormatError()
	}
	folderNames := make(map[string]string, len(doc.Folders))
	for _, f := range doc.Folders {
		if f.ID != "" && strings.TrimSpace(f.Name) != "" {
			folderNames[f.ID] = strings.TrimSpace(f.Name)
		}
	}

	records := make([]rawRecord, 0, len(doc.Items))
	for _, it := range doc.Items {
		rec := rawRecord{
			Name: it.Name,
			Note: it.Notes,
		}
		if it.Type != 1 || it.Login == nil {
			rec.NonLogin = true
			records = append(records, rec)
			continue
		}
		for _, u := range it.Login.URIs {
			if strings.TrimSpace(u.URI) != "" {
				rec.URLs = append(rec.URLs, u.URI)
			}
		}
		rec.Username = it.Login.Username
		rec.Password = it.Login.Password
		rec.TOTP = it.Login.TOTP
		if fname := folderNames[it.FolderID]; fname != "" {
			rec.ExtraNotes = append(rec.ExtraNotes, "Folder: "+fname)
		}
		for _, f := range it.Fields {
			k := strings.TrimSpace(f.Name)
			v := strings.TrimSpace(f.Value)
			if k != "" && v != "" {
				rec.ExtraNotes = append(rec.ExtraNotes, k+": "+v)
			}
		}
		records = append(records, rec)
	}
	return finalizeRecords("Bitwarden", records), nil
}

type protonVault struct {
	Name  string `json:"name"`
	Items []struct {
		Type string `json:"type"`
		Data struct {
			Type     string `json:"type"`
			Metadata struct {
				Name string `json:"name"`
				Note string `json:"note"`
			} `json:"metadata"`
			Content struct {
				ItemEmail    string   `json:"itemEmail"`
				ItemUsername string   `json:"itemUsername"`
				Username     string   `json:"username"`
				Password     string   `json:"password"`
				TOTPUri      string   `json:"totpUri"`
				URLs         []string `json:"urls"`
			} `json:"content"`
			ExtraFields []struct {
				FieldName string `json:"fieldName"`
				Type      string `json:"type"`
				Data      struct {
					Content string `json:"content"`
					TOTPUri string `json:"totpUri"`
				} `json:"data"`
			} `json:"extraFields"`
		} `json:"data"`
	} `json:"items"`
}

func parseProtonPassJSON(raw []byte) (*ParseResult, error) {
	var envelope struct {
		Vaults json.RawMessage `json:"vaults"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, UnsupportedFormatError()
	}

	var vaults []protonVault
	if err := json.Unmarshal(envelope.Vaults, &vaults); err != nil {
		var vaultMap map[string]protonVault
		if err2 := json.Unmarshal(envelope.Vaults, &vaultMap); err2 != nil {
			return nil, UnsupportedFormatError()
		}
		for _, v := range vaultMap {
			vaults = append(vaults, v)
		}
	}

	var records []rawRecord
	for _, v := range vaults {
		vaultName := strings.TrimSpace(v.Name)
		for _, it := range v.Items {
			itemType := strings.ToLower(strings.TrimSpace(it.Data.Type))
			if itemType == "" {
				itemType = strings.ToLower(strings.TrimSpace(it.Type))
			}
			user := it.Data.Content.ItemUsername
			if user == "" {
				user = it.Data.Content.Username
			}
			rec := rawRecord{
				URLs:     it.Data.Content.URLs,
				Name:     it.Data.Metadata.Name,
				Username: user,
				Email:    it.Data.Content.ItemEmail,
				Password: it.Data.Content.Password,
				Note:     it.Data.Metadata.Note,
				TOTP:     it.Data.Content.TOTPUri,
			}
			if itemType != "" && itemType != "login" {
				rec.NonLogin = true
				records = append(records, rec)
				continue
			}
			if vaultName != "" {
				rec.ExtraNotes = append(rec.ExtraNotes, "Vault: "+vaultName)
			}
			for _, ef := range it.Data.ExtraFields {
				if rec.TOTP == "" && strings.TrimSpace(ef.Data.TOTPUri) != "" {
					rec.TOTP = ef.Data.TOTPUri
					continue
				}
				k := strings.TrimSpace(ef.FieldName)
				val := strings.TrimSpace(ef.Data.Content)
				if k != "" && val != "" {
					rec.ExtraNotes = append(rec.ExtraNotes, k+": "+val)
				}
			}
			records = append(records, rec)
		}
	}
	return finalizeRecords("Proton Pass", records), nil
}

type onePasswordExport struct {
	Accounts []struct {
		Vaults []struct {
			Attrs struct {
				Name string `json:"name"`
			} `json:"attrs"`
			Items []struct {
				State        string `json:"state"`
				CategoryUUID string `json:"categoryUuid"`
				Overview     struct {
					Title string   `json:"title"`
					URL   string   `json:"url"`
					Tags  []string `json:"tags"`
					URLs  []struct {
						URL string `json:"url"`
					} `json:"urls"`
				} `json:"overview"`
				Details struct {
					NotesPlain  string `json:"notesPlain"`
					LoginFields []struct {
						Designation string `json:"designation"`
						Name        string `json:"name"`
						Value       string `json:"value"`
					} `json:"loginFields"`
					Sections []struct {
						Fields []struct {
							Title string          `json:"title"`
							Value json.RawMessage `json:"value"`
						} `json:"fields"`
					} `json:"sections"`
				} `json:"details"`
			} `json:"items"`
		} `json:"vaults"`
	} `json:"accounts"`
}

func parse1PasswordJSON(raw []byte) (*ParseResult, error) {
	var doc onePasswordExport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, UnsupportedFormatError()
	}

	var records []rawRecord
	for _, acct := range doc.Accounts {
		for _, v := range acct.Vaults {
			vaultName := strings.TrimSpace(v.Attrs.Name)
			for _, it := range v.Items {
				if strings.EqualFold(it.State, "deleted") {
					continue
				}
				rec := rawRecord{
					Name:     it.Overview.Title,
					Note:     it.Details.NotesPlain,
					Archived: strings.EqualFold(it.State, "archived"),
				}
				if it.Overview.URL != "" {
					rec.URLs = append(rec.URLs, it.Overview.URL)
				}
				for _, u := range it.Overview.URLs {
					if u.URL != "" {
						rec.URLs = append(rec.URLs, u.URL)
					}
				}
				for _, lf := range it.Details.LoginFields {
					switch strings.ToLower(lf.Designation) {
					case "username":
						if rec.Username == "" {
							rec.Username = lf.Value
						}
					case "password":
						if rec.Password == "" {
							rec.Password = lf.Value
						}
					}
				}
				// CategoryUUID "001" is Login in 1Password 1PUX.
				if it.CategoryUUID != "" && it.CategoryUUID != "001" {
					rec.NonLogin = true
					records = append(records, rec)
					continue
				}
				if vaultName != "" {
					rec.ExtraNotes = append(rec.ExtraNotes, "Vault: "+vaultName)
				}
				if len(it.Overview.Tags) > 0 {
					rec.ExtraNotes = append(rec.ExtraNotes, "Tags: "+strings.Join(it.Overview.Tags, ", "))
				}
				for _, sec := range it.Details.Sections {
					for _, fld := range sec.Fields {
						totpVal, strVal := extract1PasswordFieldValue(fld.Value)
						if totpVal != "" && rec.TOTP == "" {
							rec.TOTP = totpVal
							continue
						}
						title := strings.TrimSpace(fld.Title)
						if title != "" && strVal != "" {
							rec.ExtraNotes = append(rec.ExtraNotes, title+": "+strVal)
						}
					}
				}
				records = append(records, rec)
			}
		}
	}
	return finalizeRecords("1Password", records), nil
}

func extract1PasswordFieldValue(raw json.RawMessage) (totpVal, textVal string) {
	if len(raw) == 0 {
		return "", ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		if t, ok := obj["totp"].(string); ok && strings.TrimSpace(t) != "" {
			return strings.TrimSpace(t), ""
		}
		for _, k := range []string{"string", "concealed", "email", "url", "phone"} {
			if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
				return "", strings.TrimSpace(s)
			}
		}
		return "", ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
			return s, ""
		}
		return "", s
	}
	return "", ""
}
