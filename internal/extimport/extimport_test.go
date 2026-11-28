package extimport

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestZIP(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseCSVFormatsAndRules(t *testing.T) {
	// 1. Chrome CSV with UTF-8 BOM, login path stripping, strict email promotion, and non-email username with @.
	chromeCSV := "\xEF\xBB\xBFname,url,username,password,note\n" +
		"GitHub,https://www.github.com/login?return_to=%2F,alice@example.com,  secret pass  ,my note\n" +
		"Weird,https://example.org/auth/signin,not@anemail,pw2,\n" +
		"BadApp,androidapp://com.spotify.music,user@example.com,pw3,\n"

	res, err := Parse([]byte(chromeCSV))
	if err != nil {
		t.Fatalf("Parse chrome CSV failed: %v", err)
	}
	if res.Source != "Chrome / Edge / Brave / Opera" {
		t.Fatalf("source = %q, want Chrome / Edge / Brave / Opera", res.Source)
	}
	if len(res.Entries) != 2 || len(res.Failed) != 1 {
		t.Fatalf("got %d entries, %d failed (want 2, 1)", len(res.Entries), len(res.Failed))
	}
	if res.Entries[0].Address != "github.com" || res.Entries[0].Email != "alice@example.com" || res.Entries[0].Username != "" {
		t.Fatalf("entry 0 mismatch: %+v", res.Entries[0])
	}
	if res.Entries[0].SavedPassword != "  secret pass  " {
		t.Fatalf("password whitespace must be preserved verbatim, got %q", res.Entries[0].SavedPassword)
	}
	// "not@anemail" has no TLD dot, so it must stay in Username rather than moving to Email!
	if res.Entries[1].Address != "example.org" || res.Entries[1].Username != "not@anemail" || res.Entries[1].Email != "" {
		t.Fatalf("entry 1 strict email check failed: %+v", res.Entries[1])
	}
	if res.Failed[0].Reason != "Unsupported URI scheme" {
		t.Fatalf("androidapp failure reason = %q, want Unsupported URI scheme", res.Failed[0].Reason)
	}

	// 2. Firefox CSV: noisy metadata (guid, httpRealm, formActionOrigin, timestamps) must NOT pollute Note.
	ffCSV := "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n" +
		"https://news.ycombinator.com/login,pg,hunter2,,https://news.ycombinator.com,{abc-123},100,200,300\n"
	ffRes, err := Parse([]byte(ffCSV))
	if err != nil {
		t.Fatalf("Parse firefox CSV failed: %v", err)
	}
	if ffRes.Source != "Firefox" || len(ffRes.Entries) != 1 {
		t.Fatalf("unexpected firefox result: %+v", ffRes)
	}
	if ffRes.Entries[0].Note != "" {
		t.Fatalf("firefox noisy metadata polluted note: %q", ffRes.Entries[0].Note)
	}

	// 3. Proton Pass CSV: preserves separate email + username, TOTP, vault extra note, skips non-login.
	ppCSV := "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n" +
		"login,Work,https://portal.company.com/signin,work@company.com,jdoe,pw123,base note,JBSWY3DPEHPK3PXP,111,222,Personal\n" +
		"note,Wifi,, , , ,ssid: home,,111,222,Personal\n"
	ppRes, err := Parse([]byte(ppCSV))
	if err != nil {
		t.Fatalf("Parse Proton Pass CSV failed: %v", err)
	}
	if ppRes.Source != "Proton Pass" || len(ppRes.Entries) != 1 || len(ppRes.Failed) != 1 {
		t.Fatalf("unexpected Proton Pass result: entries=%d failed=%d src=%q", len(ppRes.Entries), len(ppRes.Failed), ppRes.Source)
	}
	e := ppRes.Entries[0]
	if e.Email != "work@company.com" || e.Username != "jdoe" || e.TOTP != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("proton fields mismatch: %+v", e)
	}
	if e.Note != "base note\nvault: Personal" {
		t.Fatalf("proton note = %q, want %q", e.Note, "base note\nvault: Personal")
	}
	if ppRes.Failed[0].Reason != "Not a login item" {
		t.Fatalf("non-login reason = %q", ppRes.Failed[0].Reason)
	}

	// 4. LastPass CSV: maps extra->Note, grouping->Note, skips http://sn secure notes.
	lpCSV := "url,username,password,totp,extra,name,grouping,fav\n" +
		"https://bank.example.com:8443/app,me@bank.com,secret,,my extra,MyBank,Finance,1\n" +
		"http://sn,,, ,secret note,Passport,Docs,0\n"
	lpRes, err := Parse([]byte(lpCSV))
	if err != nil {
		t.Fatalf("Parse LastPass CSV failed: %v", err)
	}
	if lpRes.Source != "LastPass" || len(lpRes.Entries) != 1 || len(lpRes.Failed) != 1 {
		t.Fatalf("unexpected LastPass result: %+v", lpRes)
	}
	if lpRes.Entries[0].Address != "bank.example.com:8443" || lpRes.Entries[0].Note != "my extra\ngrouping: Finance" {
		t.Fatalf("LastPass entry mismatch: %+v", lpRes.Entries[0])
	}
	if lpRes.Failed[0].Reason != "Not a login item" {
		t.Fatalf("LastPass secure note reason = %q", lpRes.Failed[0].Reason)
	}
}

func TestParseBitwardenProtonAnd1PasswordJSONAndZIP(t *testing.T) {
	// 1. Bitwarden JSON: multiple distinct URLs produce separate profiles, androidapp ignored when web URL exists, custom fields appended.
	bwJSON := `{
		"encrypted": false,
		"folders": [{"id": "f1", "name": "Dev"}],
		"items": [
			{
				"type": 1,
				"folderId": "f1",
				"name": "GitHub",
				"notes": "main dev",
				"fields": [{"name": "PIN", "value": "9999"}],
				"login": {
					"uris": [
						{"uri": "https://github.com/login"},
						{"uri": "https://gist.github.com/auth"},
						{"uri": "https://www.github.com/settings"},
						{"uri": "androidapp://com.github.android"}
					],
					"username": "dev@github.example.com",
					"password": "bw-password",
					"totp": "otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP"
				}
			},
			{
				"type": 3,
				"name": "Visa Card",
				"notes": "4111"
			}
		]
	}`
	bwRes, err := Parse([]byte(bwJSON))
	if err != nil {
		t.Fatalf("Parse Bitwarden JSON failed: %v", err)
	}
	if bwRes.Source != "Bitwarden" || len(bwRes.Entries) != 2 || len(bwRes.Failed) != 1 {
		t.Fatalf("unexpected Bitwarden result: entries=%d failed=%d", len(bwRes.Entries), len(bwRes.Failed))
	}
	if bwRes.Entries[0].Address != "github.com" || bwRes.Entries[1].Address != "gist.github.com" {
		t.Fatalf("expected deduplicated hosts github.com and gist.github.com, got %q and %q", bwRes.Entries[0].Address, bwRes.Entries[1].Address)
	}
	if bwRes.Entries[0].Note != "main dev\nFolder: Dev\nPIN: 9999" {
		t.Fatalf("Bitwarden note = %q", bwRes.Entries[0].Note)
	}
	if bwRes.Failed[0].Reason != "Not a login item" {
		t.Fatalf("Bitwarden card reason = %q", bwRes.Failed[0].Reason)
	}

	// Encrypted Bitwarden JSON returns clear error.
	if _, err := Parse([]byte(`{"encrypted": true, "items": []}`)); err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Fatalf("expected clear encrypted Bitwarden error, got %v", err)
	}

	// 2. 1Password .1pux ZIP
	onePassData := `{
		"accounts": [{
			"vaults": [{
				"attrs": {"name": "Work"},
				"items": [{
					"state": "active",
					"categoryUuid": "001",
					"overview": {
						"title": "AWS",
						"url": "https://console.aws.amazon.com/iam",
						"tags": ["cloud", "prod"]
					},
					"details": {
						"notesPlain": "root acct",
						"loginFields": [
							{"designation": "username", "value": "ops@company.com"},
							{"designation": "password", "value": "aws-pass"}
						],
						"sections": [{
							"fields": [
								{"title": "One-Time Password", "value": {"totp": "JBSWY3DPEHPK3PXP"}},
								{"title": "Account ID", "value": {"string": "123456789012"}}
							]
						}]
					}
				}]
			}]
		}]
	}`
	puxZIP := makeTestZIP(t, map[string]string{"export.data": onePassData})
	puxRes, err := Parse(puxZIP)
	if err != nil {
		t.Fatalf("Parse 1Password .1pux failed: %v", err)
	}
	if puxRes.Source != "1Password" || len(puxRes.Entries) != 1 {
		t.Fatalf("unexpected 1Password result: %+v", puxRes)
	}
	if puxRes.Entries[0].Address != "console.aws.amazon.com" || puxRes.Entries[0].Email != "ops@company.com" || puxRes.Entries[0].TOTP != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("1Password entry mismatch: %+v", puxRes.Entries[0])
	}
	if !strings.Contains(puxRes.Entries[0].Note, "Account ID: 123456789012") || !strings.Contains(puxRes.Entries[0].Note, "Tags: cloud, prod") {
		t.Fatalf("1Password note missing extras: %q", puxRes.Entries[0].Note)
	}

	// 3. Proton Pass ZIP (map-keyed vaults format)
	protonData := `{
		"vaults": {
			"v1": {
				"name": "Default",
				"items": [{
					"data": {
						"type": "login",
						"metadata": {"name": "Fastmail", "note": "mail"},
						"content": {
							"itemEmail": "me@fastmail.com",
							"itemUsername": "meuser",
							"password": "fm-pw",
							"totpUri": "otpauth://totp/Fastmail?secret=JBSWY3DPEHPK3PXP",
							"urls": ["https://app.fastmail.com/mail/Inbox"]
						}
					}
				}]
			}
		}
	}`
	protonZIP := makeTestZIP(t, map[string]string{"Proton Pass/data.json": protonData})
	protonRes, err := Parse(protonZIP)
	if err != nil {
		t.Fatalf("Parse Proton Pass ZIP failed: %v", err)
	}
	if protonRes.Source != "Proton Pass" || len(protonRes.Entries) != 1 {
		t.Fatalf("unexpected Proton Pass ZIP result: %+v", protonRes)
	}
	if protonRes.Entries[0].Address != "app.fastmail.com" || protonRes.Entries[0].Email != "me@fastmail.com" || protonRes.Entries[0].Username != "meuser" {
		t.Fatalf("Proton Pass ZIP entry mismatch: %+v", protonRes.Entries[0])
	}

	// 4. Dashlane ZIP (credentials.csv)
	dashZIP := makeTestZIP(t, map[string]string{
		"credentials.csv": "title,url,username,password,note,otpSecret\nStripe,https://dashboard.stripe.com/login,fin@corp.com,st-pw,billing,JBSWY3DPEHPK3PXP\n",
	})
	dashRes, err := Parse(dashZIP)
	if err != nil {
		t.Fatalf("Parse Dashlane ZIP failed: %v", err)
	}
	if dashRes.Source != "Dashlane" || len(dashRes.Entries) != 1 || dashRes.Entries[0].Address != "dashboard.stripe.com" {
		t.Fatalf("unexpected Dashlane ZIP result: %+v", dashRes)
	}
}

func TestUnsupportedFormatErrorAndFailedCSV(t *testing.T) {
	_, err := Parse([]byte("just some random text without headers"))
	if !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "1Password\n  Apple Passwords / Safari\n  Bitwarden") || !strings.Contains(msg, IssuesURL) {
		t.Fatalf("unexpected unsupported format message:\n%s", msg)
	}

	dir := t.TempDir()
	outPath, err := WriteFailedCSV(dir, []FailedEntry{
		{URL: "bad", Username: "u", Email: "e@x.com", Password: "p", Reason: "Missing or invalid site address"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(outPath) != "vp_import_failed.csv" {
		t.Fatalf("failed filename = %q, want vp_import_failed.csv", filepath.Base(outPath))
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 2 || rows[0][4] != "vpFailedReason" || rows[1][4] != "Missing or invalid site address" {
		t.Fatalf("unexpected failed CSV rows: %+v err=%v", rows, err)
	}
}
