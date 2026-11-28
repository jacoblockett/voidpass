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
		"Spotify,androidapp://com.spotify.music,user@example.com,pw3,\n" +
		",androidapp://com.unnamed.app,user@example.com,pw4,\n" +
		"Home Wi-Fi,,,wifi-pass,living room\n" +
		"store,,user@example.com,pw5,\n"

	res, err := Parse([]byte(chromeCSV))
	if err != nil {
		t.Fatalf("Parse chrome CSV failed: %v", err)
	}
	if res.Source != "Chrome / Edge / Brave / Opera" {
		t.Fatalf("source = %q, want Chrome / Edge / Brave / Opera", res.Source)
	}
	if len(res.Entries) != 4 || len(res.Failed) != 2 {
		t.Fatalf("got %d entries, %d failed (want 4, 2): entries=%+v failed=%+v", len(res.Entries), len(res.Failed), res.Entries, res.Failed)
	}
	if res.Entries[0].Target != "github.com" || res.Entries[0].Email != "alice@example.com" || res.Entries[0].Username != "" {
		t.Fatalf("entry 0 mismatch: %+v", res.Entries[0])
	}
	if res.Entries[0].SavedPassword != "  secret pass  " {
		t.Fatalf("password whitespace must be preserved verbatim, got %q", res.Entries[0].SavedPassword)
	}
	// "not@anemail" has no TLD dot, so it must stay in Username rather than moving to Email!
	if res.Entries[1].Target != "example.org" || res.Entries[1].Username != "not@anemail" || res.Entries[1].Email != "" {
		t.Fatalf("entry 1 strict email check failed: %+v", res.Entries[1])
	}
	// Named androidapp-only login imports under normalized Name ("spotify"), and URL-less "Home Wi-Fi" imports under "home wi-fi".
	if res.Entries[2].Target != "spotify" || res.Entries[2].Name != "Spotify" {
		t.Fatalf("entry 2 androidapp fallback to Name failed: %+v", res.Entries[2])
	}
	if res.Entries[3].Target != "home wi-fi" || res.Entries[3].Name != "Home Wi-Fi" || res.Entries[3].SavedPassword != "wifi-pass" {
		t.Fatalf("entry 3 URL-less named login failed: %+v", res.Entries[3])
	}
	if res.Failed[0].Reason != "Unsupported URI scheme" {
		t.Fatalf("unnamed androidapp failure reason = %q, want Unsupported URI scheme", res.Failed[0].Reason)
	}
	if res.Failed[1].Reason != "Profile name conflicts with reserved command" {
		t.Fatalf("reserved name failure reason = %q, want Profile name conflicts with reserved command", res.Failed[1].Reason)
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
	if lpRes.Entries[0].Target != "bank.example.com:8443" || lpRes.Entries[0].Note != "my extra\ngrouping: Finance" {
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
	if bwRes.Entries[0].Target != "github.com" || bwRes.Entries[1].Target != "gist.github.com" {
		t.Fatalf("expected deduplicated hosts github.com and gist.github.com, got %q and %q", bwRes.Entries[0].Target, bwRes.Entries[1].Target)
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
	if puxRes.Entries[0].Target != "console.aws.amazon.com" || puxRes.Entries[0].Email != "ops@company.com" || puxRes.Entries[0].TOTP != "JBSWY3DPEHPK3PXP" {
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
	if protonRes.Entries[0].Target != "app.fastmail.com" || protonRes.Entries[0].Email != "me@fastmail.com" || protonRes.Entries[0].Username != "meuser" {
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
	if dashRes.Source != "Dashlane" || len(dashRes.Entries) != 1 || dashRes.Entries[0].Target != "dashboard.stripe.com" {
		t.Fatalf("unexpected Dashlane ZIP result: %+v", dashRes)
	}
}

func TestParseImcryptCSV(t *testing.T) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"record_type", "id", "created", "updated", "type", "title", "archived",
		"email", "username", "password", "password_created", "previous_passwords_json",
		"websites_json", "two_factor_secret", "notes", "ruleset_json", "name",
		"group_item_ids_json", "session_length_ms", "record_json",
	}
	_ = w.Write(header)

	// Login item with multiple websites (including duplicate host), TOTP, custom ruleset, TTL, and canonical record_json.
	loginRecord := `{"created":100,"updated":200,"type":"LOGIN","title":"Bank Personal","archived":false,"email":"me@bank.com","username":"bankuser","password":"imcrypt-pw","passwordCreated":150,"prevPasswords":["old-pw"],"websites":["https://www.bank.example.com/login","https://bank.example.com/portal","https://auth.bank.example.com"],"twoFactorSecret":"JBSWY3DPEHPK3PXP","notes":"checking account","ruleset":{"optional":false,"minLength":16,"maxLength":24,"passwordTTLIncrement":6,"passwordTTLUnit":1,"reuse":false,"charset":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789","sameCharMax":2,"atMostConstraints":[{"type":"AMC","iterations":4,"charset":"0123456789"}],"atLeastConstraints":[{"type":"ALC","iterations":2,"charset":"ABCDEFGHIJKLMNOPQRSTUVWXYZ"},{"type":"ALC","iterations":2,"charset":"0123456789"}]}}`
	_ = w.Write([]string{
		"item", "z-login", "100", "200", "LOGIN", "Bank Personal", "false",
		"me@bank.com", "bankuser", "imcrypt-pw", "150", `["old-pw"]`,
		`["https://www.bank.example.com/login","https://bank.example.com/portal","https://auth.bank.example.com"]`,
		"JBSWY3DPEHPK3PXP", "checking account", `{}`, "", "", "", loginRecord,
	})

	// Non-login NOTE item must fail with "Not a login item".
	noteRecord := `{"created":300,"updated":400,"type":"NOTE","title":"Recovery Note","notes":"secret"}`
	_ = w.Write([]string{
		"item", "a-note", "300", "400", "NOTE", "Recovery Note", "false",
		"", "", "", "0", `null`, `null`, "", "secret", `{}`, "", "", "", noteRecord,
	})

	// Optional custom ruleset must NOT create a VoidPass ruleset.
	optRecord := `{"created":301,"updated":401,"type":"LOGIN","title":"OptSite","archived":false,"email":"opt@example.com","password":"optpw","websites":["https://opt.example.com"],"ruleset":{"optional":true,"minLength":20,"maxLength":20,"charset":"0123456789"}}`
	_ = w.Write([]string{
		"item", "opt-login", "301", "401", "LOGIN", "OptSite", "false",
		"opt@example.com", "", "optpw", "301", `null`, `["https://opt.example.com"]`,
		"", "", `{}`, "", "", "", optRecord,
	})

	// Imcrypt stock default (12 chars, full printable ASCII, no constraints, optional=false) must NOT create a VoidPass ruleset.
	defRecord := `{"created":302,"updated":402,"type":"LOGIN","title":"DefSite","archived":false,"email":"def@example.com","password":"defpw","websites":["https://def.example.com"],"ruleset":{"optional":false,"minLength":12,"maxLength":12,"charset":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789` + "`~!@#$%^&*()-_=+[{]}\\\\|;:'\\\",<.>/?" + `"}}`
	_ = w.Write([]string{
		"item", "def-login", "302", "402", "LOGIN", "DefSite", "false",
		"def@example.com", "", "defpw", "302", `null`, `["https://def.example.com"]`,
		"", "", `{}`, "", "", "", defRecord,
	})

	// Archived login must be skipped and recorded in Failed with "Archived item".
	archRecord := `{"created":303,"updated":403,"type":"LOGIN","title":"OldSite","archived":true,"email":"old@example.com","password":"oldpw","websites":["https://old.example.com"]}`
	_ = w.Write([]string{
		"item", "arch-login", "303", "403", "LOGIN", "OldSite", "true",
		"old@example.com", "", "oldpw", "303", `null`, `["https://old.example.com"]`,
		"", "", `{}`, "", "", "", archRecord,
	})

	// Group row referencing z-login and a-note.
	groupRecord := `{"created":10,"updated":20,"items":["z-login","a-note"],"name":"Finance"}`
	_ = w.Write([]string{
		"group", "g1", "10", "20", "", "", "", "", "", "", "", "", "", "", "", "",
		"Finance", `["z-login","a-note"]`, "", groupRecord,
	})

	// Settings row must be ignored silently (not added to Failed).
	_ = w.Write([]string{
		"settings", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
		"", "", "600000", `{"sessionLength":600000}`,
	})
	w.Flush()

	res, err := Parse(buf.Bytes())
	if err != nil {
		t.Fatalf("Parse Imcrypt CSV failed: %v", err)
	}
	if res.Source != "Imcrypt" || !res.HasRulesets || !res.HasExpires {
		t.Fatalf("unexpected Imcrypt metadata: source=%q hasRS=%v hasExp=%v", res.Source, res.HasRulesets, res.HasExpires)
	}
	if len(res.Entries) != 4 || len(res.Failed) != 2 {
		t.Fatalf("got %d entries, %d failed (want 4, 2): entries=%+v failed=%+v", len(res.Entries), len(res.Failed), res.Entries, res.Failed)
	}
	if res.Entries[0].Target != "bank.example.com" || res.Entries[1].Target != "auth.bank.example.com" ||
		res.Entries[2].Target != "opt.example.com" || res.Entries[3].Target != "def.example.com" {
		t.Fatalf("unexpected targets: %+v", res.Entries)
	}
	if res.Entries[2].Ruleset != nil {
		t.Fatalf("optional Imcrypt ruleset must not produce a VoidPass ruleset, got %+v", res.Entries[2].Ruleset)
	}
	if res.Entries[3].Ruleset != nil {
		t.Fatalf("Imcrypt stock default ruleset must not produce a VoidPass ruleset, got %+v", res.Entries[3].Ruleset)
	}
	e := res.Entries[0]
	if e.Name != "Bank Personal" || e.Email != "me@bank.com" || e.Username != "bankuser" || e.SavedPassword != "imcrypt-pw" || e.TOTP != "JBSWY3DPEHPK3PXP" || e.Expires != "6mo" {
		t.Fatalf("unexpected Imcrypt entry: %+v", e)
	}
	if e.Ruleset == nil || e.Ruleset.Length != 16 || len(e.Ruleset.SameCharMaxConstraints) != 1 || e.Ruleset.SameCharMaxConstraints[0].Iterations != 2 || len(e.Ruleset.AtLeastConstraints) != 2 || len(e.Ruleset.AtMostConstraints) != 1 {
		t.Fatalf("unexpected converted Imcrypt ruleset: %+v", e.Ruleset)
	}
	if e.Note != "checking account\nGroup: Finance" {
		t.Fatalf("Imcrypt note = %q, want %q", e.Note, "checking account\nGroup: Finance")
	}
	if strings.Contains(e.Note, "old-pw") {
		t.Fatalf("previous passwords must never leak into Note: %q", e.Note)
	}
	if res.Failed[0].Reason != "Not a login item" || res.Failed[1].Reason != "Archived item" {
		t.Fatalf("unexpected failed reasons: %+v", res.Failed)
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
		{URL: "bad", Username: "u", Email: "e@x.com", Password: "p", Reason: "Missing or invalid profile name"},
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
	if err != nil || len(rows) != 2 || rows[0][4] != "vpFailedReason" || rows[1][4] != "Missing or invalid profile name" {
		t.Fatalf("unexpected failed CSV rows: %+v err=%v", rows, err)
	}
}
