package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/ui"
)

type testPrompter struct {
	interactive      bool
	pw               string
	savedPW          string
	confirm          bool
	rootAction       string
	rootErr          error
	selectChoice     string
	selectCalls      []string
	selectOptions    [][]string
	multiChoice      []string
	multiCalls       []string
	seedChangeChoice string
	seedChangeFields []string
	siteEditOut      ui.SitePromptInput
}

func (p *testPrompter) IsInteractive() bool { return p.interactive }
func (p *testPrompter) MasterPassword(string) (string, error) {
	return p.pw, nil
}
func (p *testPrompter) Secret(string, string) (string, error) {
	if p.savedPW != "" {
		return p.savedPW, nil
	}
	return p.pw, nil
}
func (p *testPrompter) RootAction() (string, error) {
	if p.rootErr != nil {
		return "", p.rootErr
	}
	if p.rootAction != "" {
		return p.rootAction, nil
	}
	return "derive", nil
}
func (p *testPrompter) Address(string) (string, error)               { return "example.com", nil }
func (p *testPrompter) Input(string, func(string) error) (string, error) { return "", nil }
func (p *testPrompter) Confirm(string, string) (bool, error) { return p.confirm, nil }
func (p *testPrompter) Select(title string, options []string) (string, error) {
	p.selectCalls = append(p.selectCalls, title)
	p.selectOptions = append(p.selectOptions, append([]string(nil), options...))
	if p.selectChoice != "" {
		return p.selectChoice, nil
	}
	if len(options) > 0 {
		return options[0], nil
	}
	return "", nil
}
func (p *testPrompter) MultiSelect(title string, options []string) ([]string, error) {
	p.multiCalls = append(p.multiCalls, title)
	if p.multiChoice != nil {
		return p.multiChoice, nil
	}
	return options, nil
}

func (p *testPrompter) SeedChangeChoice(changedField string) (string, error) {
	p.seedChangeFields = append(p.seedChangeFields, changedField)
	if p.seedChangeChoice != "" {
		return p.seedChangeChoice, nil
	}
	return "cancel", nil
}
func (p *testPrompter) RulesetBuilder(string, *ruleset.Ruleset) (ruleset.Ruleset, error) {
	return ruleset.DefaultRuleset(), nil
}
func (p *testPrompter) SiteEditor(string, ui.SitePromptInput, []string, string) (ui.SitePromptInput, error) {
	return p.siteEditOut, nil
}

func newTestApp(t *testing.T, storePath, masterPW string, now time.Time) (*App, *bytes.Buffer, *bytes.Buffer, *string, *testPrompter) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var copied string
	prompter := &testPrompter{pw: masterPW}
	app := &App{
		Stdin:           strings.NewReader(masterPW + "\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Prompter:        prompter,
		CopyToClipboard: func(s string) error { copied = s; return nil },
		StorePath:       storePath,
		Argon2Params:    crypto.Argon2Params{Memory: 8 * 1024, Iterations: 1, Threads: 1},
		InitialChaff:    25,
		Now:             func() time.Time { return now },
	}
	return app, &stdout, &stderr, &copied, prompter
}

func TestEndToEndStatelessAccountsFieldPullsAndSavedPassword(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, ".voidpass", "store")
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Stateless derivation leaves zero files on disk and normalizes URLs.
	app, out, _, copied, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app.Run([]string{"https://www.EXAMPLE.com/", "--print"}); err != nil {
		t.Fatalf("stateless derive failed: %v", err)
	}
	pwDefault := strings.TrimSpace(out.String())
	if len(pwDefault) != 12 || *copied != pwDefault {
		t.Fatalf("unexpected stateless password %q copied=%q", pwDefault, *copied)
	}
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("stateless derivation must not create store file")
	}

	// 2. Accounts (username/email) are case-sensitive and seed distinct stateless passwords.
	aAdmin, oAdmin, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdmin.Run([]string{"example.com", "admin", "-p"})
	pwAdmin := strings.TrimSpace(oAdmin.String())

	aAdminCap, oAdminCap, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdminCap.Run([]string{"example.com", "Admin", "-p"})
	pwAdminCap := strings.TrimSpace(oAdminCap.String())

	aAdmin1, oAdmin1, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdmin1.Run([]string{"example.com", "admin1", "-p"})
	pwAdmin1 := strings.TrimSpace(oAdmin1.String())

	if pwAdmin == pwDefault || pwAdmin == pwAdminCap || pwAdmin == pwAdmin1 || pwAdminCap == pwAdmin1 {
		t.Fatalf("expected distinct case-sensitive account passwords: default=%q admin=%q Admin=%q admin1=%q",
			pwDefault, pwAdmin, pwAdminCap, pwAdmin1)
	}

	// 3. Adding --expires creates store WITHOUT changing unrotated derived password.
	app3, out3, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app3.Run([]string{"example.com", "admin", "--expires", "30d", "-p"}); err != nil {
		t.Fatalf("--expires failed: %v", err)
	}
	if strings.TrimSpace(out3.String()) != pwAdmin {
		t.Fatalf("--expires changed unrotated password: got %q, want %q", strings.TrimSpace(out3.String()), pwAdmin)
	}

	// 4. Expired password prints non-blocking warning and still derives.
	tExpired := t0.AddDate(0, 0, 36)
	app4, out4, err4, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app4.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out4.String()) != pwAdmin || !strings.Contains(err4.String(), "expired 6 days ago") {
		t.Fatalf("unexpected expired behavior: out=%q err=%q", out4.String(), err4.String())
	}

	// 5. Update site with email, note (@file + append), recovery codes, and TOTP.
	// Adding an email when username is already set changes the combined (username, email) credential seed,
	// so the password-change choice dialog triggers!
	notePath := filepath.Join(dir, "note.txt")
	_ = os.WriteFile(notePath, []byte("Studio A"), 0o600)
	app5, _, _, copiedOld5, p5 := newTestApp(t, storePath, "hunter2-master", tExpired)
	p5.seedChangeChoice = "continue"
	if err := app5.Run([]string{
		"update", "site", "example.com", "admin",
		"-m", "admin@example.com",
		"-n", "@" + notePath,
		"--append-note", "Room 42",
		"-c", "AAAA-1111,BBBB-2222",
		"--add-recovery", "CCCC-3333",
		"-t", "JBSWY3DPEHPK3PXP",
	}); err != nil {
		t.Fatalf("update site failed: %v", err)
	}
	if len(p5.seedChangeFields) != 1 || p5.seedChangeFields[0] != "email" || *copiedOld5 != pwAdmin {
		t.Fatalf("expected email seed change prompt copying old password, fields=%v copied=%q", p5.seedChangeFields, *copiedOld5)
	}

	// 6. Pull individual fields via root flags (even querying by email finds the username-seeded row!).
	aU, _, _, copiedU, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aU.Run([]string{"example.com", "admin@example.com", "-u"}); err != nil || *copiedU != "admin" {
		t.Fatalf("-u via email lookup failed: copied=%q err=%v", *copiedU, err)
	}

	aMulti, outMulti, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aMulti.Run([]string{"example.com", "admin", "-u", "-m"}); err != nil {
		t.Fatalf("-u -m failed: %v", err)
	}
	if !strings.Contains(outMulti.String(), "Username: admin") || !strings.Contains(outMulti.String(), "Email: admin@example.com") {
		t.Fatalf("unexpected multi-pull output:\n%s", outMulti.String())
	}

	aT, outT, errT, copiedT, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aT.Run([]string{"example.com", "admin", "-t"}); err != nil {
		t.Fatalf("-t failed: %v", err)
	}
	if len(*copiedT) != 6 || outT.Len() != 0 || !strings.Contains(errT.String(), "valid ") {
		t.Fatalf("unexpected -t output: copied=%q out=%q err=%q", *copiedT, outT.String(), errT.String())
	}

	// 7. Save legacy password and verify --rotate deletes it.
	aDecline, _, _, _, pDecline := newTestApp(t, storePath, "hunter2-master", tExpired)
	pDecline.confirm = false
	pDecline.savedPW = "LegacyPass!99"
	errDecline := aDecline.Run([]string{"update", "site", "example.com", "admin", "--save-password"})
	var notice *NoticeError
	if !errors.As(errDecline, &notice) {
		t.Fatalf("expected NoticeError when declining --save-password, got %v", errDecline)
	}

	aSave, _, _, _, pSave := newTestApp(t, storePath, "hunter2-master", tExpired)
	pSave.confirm = true
	pSave.savedPW = "LegacyPass!99"
	if err := aSave.Run([]string{"update", "site", "example.com", "admin", "--save-password"}); err != nil {
		t.Fatalf("--save-password failed: %v", err)
	}

	aPullSaved, outSaved, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aPullSaved.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outSaved.String()) != "LegacyPass!99" {
		t.Fatalf("expected saved password LegacyPass!99, got %q", strings.TrimSpace(outSaved.String()))
	}

	aRot, outRot, errRot, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aRot.Run([]string{"example.com", "admin", "--rotate", "-p"}); err != nil {
		t.Fatal(err)
	}
	pwRotated := strings.TrimSpace(outRot.String())
	if pwRotated == "LegacyPass!99" || pwRotated == pwAdmin || len(pwRotated) != 12 {
		t.Fatalf("expected fresh 12-char derived password after rotate, got %q", pwRotated)
	}
	if !strings.Contains(errRot.String(), "Password for site profile example.com [admin/admin@example.com] has been rotated.") {
		t.Fatalf("expected rotation confirmation notice, got %q", errRot.String())
	}

	// 8. Site-first multi-account discovery: create second account by email under example.com,
	// then run `vp example.com` interactively -> prompts with account labels!
	aStudio2, _, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStudio2.Run([]string{"create", "site", "example.com", "-m", "studio2@example.com", "-n", "Room 2"}); err != nil {
		t.Fatalf("create second account failed: %v", err)
	}

	aPick, outPick, _, _, pPick := newTestApp(t, storePath, "hunter2-master", tExpired)
	pPick.interactive = true
	pPick.selectChoice = "studio2@example.com"
	if err := aPick.Run([]string{"example.com", "-n", "-p"}); err != nil {
		t.Fatalf("site-first account pick failed: %v", err)
	}
	if strings.TrimSpace(outPick.String()) != "Room 2" {
		t.Fatalf("expected Room 2, got %q", outPick.String())
	}
	if len(pPick.selectCalls) != 1 || !strings.Contains(pPick.selectCalls[0], "Multiple accounts exist for example.com") {
		t.Fatalf("expected multi-account prompt, got calls: %v", pPick.selectCalls)
	}

	// 8b. Password derivation with multiple accounts also offers "Don't use an account".
	aNoAcct, outNoAcct, _, _, pNoAcct := newTestApp(t, storePath, "hunter2-master", tExpired)
	pNoAcct.interactive = true
	pNoAcct.selectChoice = unnamedStatelessChoice
	if err := aNoAcct.Run([]string{"example.com", "-p"}); err != nil {
		t.Fatalf("multi-account 'Don't use an account' derive failed: %v", err)
	}
	if strings.TrimSpace(outNoAcct.String()) != pwDefault {
		t.Fatalf("expected stateless default password %q, got %q", pwDefault, strings.TrimSpace(outNoAcct.String()))
	}
	if len(pNoAcct.selectOptions) != 1 || pNoAcct.selectOptions[0][len(pNoAcct.selectOptions[0])-1] != "Don't use an account" {
		t.Fatalf("expected 'Don't use an account' in multi-account options, got %v", pNoAcct.selectOptions)
	}

	// 9. Multi-select delete site removes all selected accounts in one operation (no parenthetical noise).
	aDelMulti, outDelMulti, _, _, pDelMulti := newTestApp(t, storePath, "hunter2-master", tExpired)
	pDelMulti.interactive = true
	pDelMulti.multiChoice = []string{"admin (admin@example.com)", "studio2@example.com"}
	if err := aDelMulti.Run([]string{"rm", "site", "example.com"}); err != nil {
		t.Fatalf("multi-select delete site failed: %v", err)
	}
	if len(pDelMulti.multiCalls) != 1 || !strings.Contains(outDelMulti.String(), "Deleted 2 site profiles for example.com.") || strings.Contains(outDelMulti.String(), "stateless") {
		t.Fatalf("expected clean multi-select delete of 2 accounts, calls=%v out=%q", pDelMulti.multiCalls, outDelMulti.String())
	}
	aStatelessAgain, outAgain, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStatelessAgain.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outAgain.String()) != pwAdmin {
		t.Fatalf("after deleting account, expected stateless %q, got %q", pwAdmin, strings.TrimSpace(outAgain.String()))
	}

	// 10. Esc exit in interactive root menu returns nil cleanly.
	aEsc, _, _, _, pEsc := newTestApp(t, storePath, "hunter2-master", tExpired)
	pEsc.rootErr = ui.ErrExit
	if err := aEsc.Run(nil); err != nil {
		t.Fatalf("expected clean exit on ui.ErrExit, got %v", err)
	}
}

func TestSeedChangeChoicesOnUsernameEmailUpdate(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Create site with email old@corp.com
	a1, _, _, _, _ := newTestApp(t, storePath, "master", now)
	if err := a1.Run([]string{"create", "site", "corp.example.com", "-m", "old@corp.com"}); err != nil {
		t.Fatal(err)
	}
	aOrig, outOrig, _, _, _ := newTestApp(t, storePath, "master", now)
	if err := aOrig.Run([]string{"corp.example.com", "old@corp.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	origPW := strings.TrimSpace(outOrig.String())

	// Case 1: Cancel leaves old email intact.
	aCancel, _, _, _, pCancel := newTestApp(t, storePath, "master", now)
	pCancel.seedChangeChoice = "cancel"
	err := aCancel.Run([]string{"update", "site", "corp.example.com", "old@corp.com", "-m", "new@corp.com"})
	var notice *NoticeError
	if !errors.As(err, &notice) || len(pCancel.seedChangeFields) != 1 || pCancel.seedChangeFields[0] != "email" {
		t.Fatalf("expected cancel NoticeError for email change, got err=%v fields=%v", err, pCancel.seedChangeFields)
	}

	// Case 2: Continue copies previous password to clipboard immediately and switches seed to new@corp.com.
	aCont, _, _, copiedPrev, pCont := newTestApp(t, storePath, "master", now)
	pCont.seedChangeChoice = "continue"
	if err := aCont.Run([]string{"update", "site", "corp.example.com", "old@corp.com", "-m", "new@corp.com"}); err != nil {
		t.Fatalf("continue seed change failed: %v", err)
	}
	if *copiedPrev != origPW {
		t.Fatalf("expected previous password %q copied to clipboard, got %q", origPW, *copiedPrev)
	}

	aNewPW, outNewPW, _, _, _ := newTestApp(t, storePath, "master", now)
	if err := aNewPW.Run([]string{"corp.example.com", "new@corp.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	newPW := strings.TrimSpace(outNewPW.String())
	if newPW == origPW {
		t.Fatalf("expected new derived password after email seed change")
	}

	// Case 3: Save preserves current password as saved password when adding a username (which overtakes email as seed!).
	aSaveChoice, _, _, _, pSaveChoice := newTestApp(t, storePath, "master", now)
	pSaveChoice.seedChangeChoice = "save"
	if err := aSaveChoice.Run([]string{"update", "site", "corp.example.com", "new@corp.com", "-u", "jsmith"}); err != nil {
		t.Fatalf("save seed change failed: %v", err)
	}
	if len(pSaveChoice.seedChangeFields) != 1 || pSaveChoice.seedChangeFields[0] != "username" {
		t.Fatalf("expected username seed change prompt, got %v", pSaveChoice.seedChangeFields)
	}

	aAfterSave, outAfterSave, _, _, _ := newTestApp(t, storePath, "master", now)
	if err := aAfterSave.Run([]string{"corp.example.com", "jsmith", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outAfterSave.String()) != newPW {
		t.Fatalf("expected preserved password %q after choosing Save, got %q", newPW, strings.TrimSpace(outAfterSave.String()))
	}
}

func TestRulesetLifecycleAndExportImport(t *testing.T) {
	dir := t.TempDir()
	storeA := filepath.Join(dir, "storeA")
	storeB := filepath.Join(dir, "storeB")
	expFile := filepath.Join(dir, "backup.vp")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	a1, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a1.Run([]string{
		"create", "ruleset", "bank",
		"-l", "16", "-c", "alnum",
		"-a", "2:upper", "-a", "2:numeric",
		"-s", "2:alnum",
	}); err != nil {
		t.Fatalf("create ruleset failed: %v", err)
	}

	// Verify list rulesets prints just names (no one-liner clutter).
	a2, out2, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a2.Run([]string{"ls", "rulesets"}); err != nil || strings.TrimSpace(out2.String()) != "bank" {
		t.Fatalf("ls rulesets failed: out=%q err=%v", out2.String(), err)
	}

	// Verify get ruleset uses aligned Name / Length / Charset preset / Same-char max / At least.
	aGetRS, outGetRS, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGetRS.Run([]string{"get", "ruleset", "bank"}); err != nil {
		t.Fatalf("get ruleset failed: %v", err)
	}
	rsOut := outGetRS.String()
	if !strings.Contains(rsOut, "Name           bank") ||
		!strings.Contains(rsOut, "Charset        Alphanumeric") ||
		!strings.Contains(rsOut, "Same-char max  2 of Alphanumeric") ||
		!strings.Contains(rsOut, "At least       2 of Uppercase letters") ||
		strings.Contains(rsOut, "chars)") {
		t.Fatalf("unexpected aligned get ruleset output:\n%s", rsOut)
	}

	// Verify --info on unknown site returns NoticeError (no stateless info block).
	aNoInfo, _, _, _, _ := newTestApp(t, storeA, "master", now)
	errNoInfo := aNoInfo.Run([]string{"unknown.example.com", "--info"})
	var notice *NoticeError
	if !errors.As(errNoInfo, &notice) {
		t.Fatalf("expected NoticeError for --info on unstored site, got %v", errNoInfo)
	}

	// Verify Name-only profile is allowed, Site line has no parenthetical, and Name does not affect password derivation.
	a3, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a3.Run([]string{"create", "site", "mybank.example.com", "--name", "Primary", "-r", "bank", "-n", "line one\nline two", "-c", "AAA-111,BBB-222"}); err != nil {
		t.Fatalf("create site failed: %v", err)
	}
	aGetSite, outGetSite, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGetSite.Run([]string{"get", "site", "mybank.example.com"}); err != nil {
		t.Fatalf("get site failed: %v", err)
	}
	siteOut := outGetSite.String()
	if strings.Contains(siteOut, "Last rotated") ||
		strings.Contains(siteOut, "mybank.example.com (") ||
		!strings.Contains(siteOut, "Site            mybank.example.com\n") ||
		!strings.Contains(siteOut, "Name            Primary\n") ||
		!strings.Contains(siteOut, "Note            line one\n                line two") ||
		!strings.Contains(siteOut, "Recovery codes  AAA-111\n                BBB-222") {
		t.Fatalf("unexpected aligned site info output:\n%s", siteOut)
	}

	// Changing a site's ruleset triggers the password-change warning and copies the previous password.
	aBeforeRS, outBeforeRS, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aBeforeRS.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	bankPW := strings.TrimSpace(outBeforeRS.String())
	if len(bankPW) != 16 {
		t.Fatalf("expected 16-char bank password, got len=%d (%q)", len(bankPW), bankPW)
	}

	aChRS, _, _, copiedBeforeRS, pChRS := newTestApp(t, storeA, "master", now)
	pChRS.seedChangeChoice = "cancel"
	errChRS := aChRS.Run([]string{"update", "site", "mybank.example.com", "Primary", "--clear-ruleset"})
	if !errors.As(errChRS, &notice) || len(pChRS.seedChangeFields) != 1 || pChRS.seedChangeFields[0] != "ruleset" {
		t.Fatalf("expected ruleset-change warning, got err=%v fields=%v", errChRS, pChRS.seedChangeFields)
	}
	_ = copiedBeforeRS

	// Verify two github.com profiles: (admin) and (admin + admin@example.com) coexist without conflict.
	aGH1, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGH1.Run([]string{"create", "site", "github.com", "-u", "admin"}); err != nil {
		t.Fatalf("create github admin failed: %v", err)
	}
	aGH2, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGH2.Run([]string{"create", "site", "github.com", "-u", "admin", "-m", "admin@example.com"}); err != nil {
		t.Fatalf("create github admin+email should not conflict: %v", err)
	}

	// Verify vp generate quick-gen produces random alphanumeric of requested length.
	aGen, outGen, _, copiedGen, _ := newTestApp(t, storeA, "master", now)
	if err := aGen.Run([]string{"generate", "-l", "20", "-p"}); err != nil {
		t.Fatalf("vp generate failed: %v", err)
	}
	genPW := strings.TrimSpace(outGen.String())
	if len(genPW) != 20 || *copiedGen != genPW {
		t.Fatalf("expected 20-char generated password, got %q (copied=%q)", genPW, *copiedGen)
	}
	if ruleset.StringViolatesAllowedCharacters(genPW, ruleset.PresetAlnum) {
		t.Fatalf("generated password %q is not purely alphanumeric", genPW)
	}

	// Verify subcommand --help prints full usage + Arguments + Flags with nil error (no "Pflag: help requested.").
	aHelp, outHelp, errHelp, _, _ := newTestApp(t, storeA, "master", now)
	if err := aHelp.Run([]string{"import", "--help"}); err != nil {
		t.Fatalf("import --help returned error: %v", err)
	}
	if !strings.Contains(outHelp.String(), "vp import <file> [--overwrite]") ||
		!strings.Contains(outHelp.String(), "Arguments:") ||
		!strings.Contains(outHelp.String(), "--overwrite") ||
		errHelp.Len() != 0 {
		t.Fatalf("unexpected import --help output: out=%q err=%q", outHelp.String(), errHelp.String())
	}

	// Verify vp export with extensionless path treats it as a directory and writes vpstore inside.
	nestedDir := filepath.Join(dir, "newdir", "sub")
	aExpNested, outExpNested, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aExpNested.Run([]string{"export", nestedDir}); err != nil {
		t.Fatalf("nested export failed: %v", err)
	}
	if outExpNested.Len() != 0 {
		t.Fatalf("export must never dump binary to stdout, got %d bytes", outExpNested.Len())
	}
	if _, err := os.Stat(filepath.Join(nestedDir, "vpstore")); err != nil {
		t.Fatalf("expected nested export file vpstore to exist: %v", err)
	}

	// Verify vp store calls OpenInExplorer with the active store path.
	var openedPath string
	aStore, outStore, _, _, _ := newTestApp(t, storeA, "master", now)
	aStore.OpenInExplorer = func(p string) error { openedPath = p; return nil }
	if err := aStore.Run([]string{"store"}); err != nil {
		t.Fatalf("vp store failed: %v", err)
	}
	if openedPath != storeA || !strings.Contains(outStore.String(), storeA) {
		t.Fatalf("unexpected vp store result: opened=%q out=%q", openedPath, outStore.String())
	}

	// Verify vp -v / --version / version formatting.
	origVer := Version
	Version = "1.0.0"
	defer func() { Version = origVer }()
	for _, flag := range []string{"-v", "--version", "version"} {
		aVer, outVer, _, _, _ := newTestApp(t, storeA, "master", now)
		if err := aVer.Run([]string{flag}); err != nil {
			t.Fatalf("vp %s failed: %v", flag, err)
		}
		if strings.TrimSpace(outVer.String()) != "VoidPass v1.0.0" {
			t.Fatalf("vp %s = %q, want %q", flag, strings.TrimSpace(outVer.String()), "VoidPass v1.0.0")
		}
	}

	a5, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a5.Run([]string{"export", expFile}); err != nil {
		t.Fatalf("export failed: %v", err)
	}
	b1, outB1, _, _, _ := newTestApp(t, storeB, "master", now)
	if err := b1.Run([]string{"import", expFile}); err != nil {
		t.Fatalf("import into B failed: %v", err)
	}
	if strings.TrimSpace(outB1.String()) != "Done." {
		t.Fatalf("expected plain 'Done.' on import, got %q", outB1.String())
	}

	b2, outB2, _, _, _ := newTestApp(t, storeB, "master", now)
	if err := b2.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outB2.String()) != bankPW {
		t.Fatalf("device B derived %q, want %q", strings.TrimSpace(outB2.String()), bankPW)
	}

	a6, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a6.Run([]string{"delete", "ruleset", "bank"}); err == nil {
		t.Fatalf("expected delete ruleset to abort while referenced")
	}

	a7, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a7.Run([]string{"rm", "ruleset", "bank", "--force"}); err != nil {
		t.Fatalf("rm ruleset --force failed: %v", err)
	}
	a8, out8, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a8.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(out8.String())) != 12 {
		t.Fatalf("expected reverted 12-char default password, got %q", strings.TrimSpace(out8.String()))
	}
}

func TestCrossSaltIndependentStoresImportAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	storeA := filepath.Join(dir, "storeA")
	storeB := filepath.Join(dir, "storeB")
	expB := filepath.Join(dir, "fromB.vp")
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(2 * time.Hour)

	// Device A independently creates its own store + profile.
	a1, _, _, _, _ := newTestApp(t, storeA, "master-pw", t1)
	if err := a1.Run([]string{"create", "site", "alpha.example.com", "-u", "alice", "-n", "from-A"}); err != nil {
		t.Fatalf("create site on A failed: %v", err)
	}
	aDup, _, _, _, _ := newTestApp(t, storeA, "master-pw", t1)
	if err := aDup.Run([]string{"create", "site", "shared.example.com", "-u", "sam", "-n", "old-A"}); err != nil {
		t.Fatalf("create shared site on A failed: %v", err)
	}

	// Device B independently creates its own store (different global_salt) + profiles + newer shared site.
	b1, _, _, _, _ := newTestApp(t, storeB, "master-pw", t2)
	if err := b1.Run([]string{"create", "site", "beta.example.com", "-u", "bob", "-n", "from-B"}); err != nil {
		t.Fatalf("create site on B failed: %v", err)
	}
	bDup, _, _, _, _ := newTestApp(t, storeB, "master-pw", t2)
	if err := bDup.Run([]string{"create", "site", "shared.example.com", "-u", "sam", "-n", "newer-B"}); err != nil {
		t.Fatalf("create shared site on B failed: %v", err)
	}
	bExp, _, _, _, _ := newTestApp(t, storeB, "master-pw", t2)
	if err := bExp.Run([]string{"export", expB}); err != nil {
		t.Fatalf("export B failed: %v", err)
	}

	// Import B into already-initialized A (mismatched global_salts).
	aImp, outImp, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aImp.Run([]string{"import", expB}); err != nil {
		t.Fatalf("cross-salt import B into A failed: %v", err)
	}
	if strings.TrimSpace(outImp.String()) != "Done." {
		t.Fatalf("expected Done., got %q", outImp.String())
	}

	// Both alpha (from A) and beta (from B) must be readable on A.
	aGetB, outGetB, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aGetB.Run([]string{"beta.example.com", "-n", "-p"}); err != nil {
		t.Fatalf("read imported beta note failed: %v", err)
	}
	if strings.TrimSpace(outGetB.String()) != "from-B" {
		t.Fatalf("beta note = %q, want from-B", strings.TrimSpace(outGetB.String()))
	}

	// Overlapping shared.example.com (sam) must resolve to newer-B without prompting.
	aGetShared, outShared, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aGetShared.Run([]string{"shared.example.com", "-n", "-p"}); err != nil {
		t.Fatalf("read merged shared note failed: %v", err)
	}
	if strings.TrimSpace(outShared.String()) != "newer-B" {
		t.Fatalf("shared note = %q, want newer-B", strings.TrimSpace(outShared.String()))
	}

	// Wrong master password must NOT see imported beta profile!
	aWrong, _, _, _, _ := newTestApp(t, storeA, "different-master", t2)
	if err := aWrong.Run([]string{"beta.example.com", "-n", "-p"}); err == nil {
		t.Fatalf("expected wrong master password to find no site profile for beta.example.com")
	}

	// Updating imported beta profile must migrate cleanly without false self-collision.
	aUpd, _, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aUpd.Run([]string{"update", "site", "beta.example.com", "-n", "updated-on-A"}); err != nil {
		t.Fatalf("update imported beta site failed: %v", err)
	}
	aGetB2, outGetB2, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aGetB2.Run([]string{"beta.example.com", "-n", "-p"}); err != nil {
		t.Fatalf("read updated beta note failed: %v", err)
	}
	if strings.TrimSpace(outGetB2.String()) != "updated-on-A" {
		t.Fatalf("updated beta note = %q, want updated-on-A", strings.TrimSpace(outGetB2.String()))
	}

	// Deleting overlapping shared.example.com must chaff BOTH primary and extra-salt copies so old-A does not resurrect!
	aDel, _, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aDel.Run([]string{"delete", "site", "shared.example.com"}); err != nil {
		t.Fatalf("delete shared site failed: %v", err)
	}
	aAfterDel, _, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aAfterDel.Run([]string{"shared.example.com", "-n", "-p"}); err == nil {
		t.Fatalf("expected deleted shared.example.com not to resurrect old-A copy")
	}
}

func TestExternalPasswordManagerImportLifecycle(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	csvPath := filepath.Join(dir, "bitwarden.csv")
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// Pre-create an existing VoidPass profile for github.com (alice@example.com) so we verify conflict handling.
	aPre, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aPre.Run([]string{"create", "site", "github.com", "--name", "GitHub", "-m", "alice@example.com", "-n", "keep-me"}); err != nil {
		t.Fatalf("create existing site failed: %v", err)
	}

	bwCSV := "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
		"Work,0,login,GitHub,overwrite-attempt,,0,https://github.com/login,alice@example.com,old-gh-pw,\n" +
		"Personal,1,login,Reddit,my note,CustomKey: CustomVal,0,https://www.reddit.com/login,bob@example.com,reddit-legacy-pw,JBSWY3DPEHPK3PXP\n" +
		"Notes,0,note,Passport,12345,,0,,,,\n"
	if err := os.WriteFile(csvPath, []byte(bwCSV), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Declining confirmation cancels cleanly without importing Reddit or writing vp_import_failed.csv.
	aCancel, _, errCancel, _, prompterCancel := newTestApp(t, storePath, "master-pw", now)
	prompterCancel.confirm = false
	if err := aCancel.Run([]string{"import", csvPath}); err == nil {
		t.Fatalf("expected cancel NoticeError")
	}
	if !strings.Contains(errCancel.String(), "Storing fixed passwords runs counter to VoidPass's stateless model") ||
		!strings.Contains(errCancel.String(), "Retained fields:") ||
		!strings.Contains(errCancel.String(), "Detected Bitwarden export: 2 logins ready to import.") {
		t.Fatalf("missing mission warning / preview on stderr: %q", errCancel.String())
	}

	// 2. Confirming import imports Reddit, skips existing GitHub + non-login Passport, and writes vp_import_failed.csv.
	aImp, outImp, errImp, _, prompterImp := newTestApp(t, storePath, "master-pw", now)
	prompterImp.confirm = true
	if err := aImp.Run([]string{"import", csvPath}); err != nil {
		t.Fatalf("external import failed: %v", err)
	}
	failedPath := filepath.Join(dir, "vp_import_failed.csv")
	if !strings.Contains(outImp.String(), "Imported 1 site profile. 2 items failed; see "+failedPath) {
		t.Fatalf("unexpected import output: %q", outImp.String())
	}
	if !strings.Contains(errImp.String(), "Delete the unencrypted export file") {
		t.Fatalf("expected delete reminder on stderr: %q", errImp.String())
	}

	// Verify vp_import_failed.csv contains Passport (Not a login item) and GitHub (Profile already exists).
	failedRaw, err := os.ReadFile(failedPath)
	if err != nil {
		t.Fatalf("read vp_import_failed.csv: %v", err)
	}
	failedText := string(failedRaw)
	if !strings.Contains(failedText, "Not a login item") || !strings.Contains(failedText, "Profile already exists") {
		t.Fatalf("unexpected vp_import_failed.csv contents:\n%s", failedText)
	}

	// Verify Reddit returns legacy saved password, email, note + folder + custom field, and live TOTP!
	aPw, outPw, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aPw.Run([]string{"reddit.com", "-p"}); err != nil {
		t.Fatalf("lookup imported reddit failed: %v", err)
	}
	if strings.TrimSpace(outPw.String()) != "reddit-legacy-pw" {
		t.Fatalf("reddit password = %q, want reddit-legacy-pw", strings.TrimSpace(outPw.String()))
	}
	aNote, outNote, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aNote.Run([]string{"reddit.com", "-n", "-p"}); err != nil {
		t.Fatalf("lookup reddit note failed: %v", err)
	}
	if !strings.Contains(outNote.String(), "my note") || !strings.Contains(outNote.String(), "folder: Personal") || !strings.Contains(outNote.String(), "CustomKey: CustomVal") {
		t.Fatalf("unexpected reddit note: %q", outNote.String())
	}

	// Verify existing GitHub profile was NOT overwritten without --overwrite.
	aGH, outGH, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGH.Run([]string{"github.com", "-n", "-p"}); err != nil {
		t.Fatalf("lookup github note failed: %v", err)
	}
	if strings.TrimSpace(outGH.String()) != "keep-me" {
		t.Fatalf("existing github note was overwritten: %q", strings.TrimSpace(outGH.String()))
	}

	// Rotating imported Reddit clears saved password and switches to derived password!
	aRot, outRot, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aRot.Run([]string{"reddit.com", "--rotate", "-p"}); err != nil {
		t.Fatalf("rotate imported reddit failed: %v", err)
	}
	if strings.TrimSpace(outRot.String()) == "reddit-legacy-pw" || len(strings.TrimSpace(outRot.String())) != 12 {
		t.Fatalf("expected rotated 12-char derived password, got %q", strings.TrimSpace(outRot.String()))
	}

	// 3. Imcrypt CSV with custom ruleset + TTL binds a deduplicated named ruleset and honors it on --rotate.
	imcryptCSV := filepath.Join(dir, "imcrypt.csv")
	imRec1 := `{"type":"LOGIN","title":"BankOne","email":"a@bank.com","password":"legacy1","websites":["https://bank1.example.com","https://bank2.example.com"],"notes":"n1","ruleset":{"optional":false,"minLength":16,"maxLength":16,"passwordTTLIncrement":90,"passwordTTLUnit":0,"charset":"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ","sameCharMax":2,"atLeastConstraints":[{"type":"ALC","iterations":4,"charset":"0123456789"}]}}`
	imContent := "record_type,id,created,updated,type,title,archived,email,username,password,password_created,previous_passwords_json,websites_json,two_factor_secret,notes,ruleset_json,name,group_item_ids_json,session_length_ms,record_json\n" +
		"item,i1,1,2,LOGIN,BankOne,false,a@bank.com,,legacy1,1,[],[],,n1,{},,,,\"" + strings.ReplaceAll(imRec1, `"`, `""`) + "\"\n"
	if err := os.WriteFile(imcryptCSV, []byte(imContent), 0o600); err != nil {
		t.Fatal(err)
	}
	aIm, outIm, errIm, _, prompterIm := newTestApp(t, storePath, "master-pw", now)
	prompterIm.confirm = true
	if err := aIm.Run([]string{"import", imcryptCSV}); err != nil {
		t.Fatalf("imcrypt import failed: %v", err)
	}
	if !strings.Contains(errIm.String(), "rulesets, and expiration intervals") {
		t.Fatalf("expected rulesets + expiration intervals in retained fields: %q", errIm.String())
	}
	if !strings.Contains(outIm.String(), "Imported 2 site profiles and 1 ruleset.") {
		t.Fatalf("expected 2 profiles sharing 1 deduplicated ruleset, got %q", outIm.String())
	}
	// Verify the created ruleset name uses imcrypt-<5-char-id> (not a hostname).
	aLs, outLs, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aLs.Run([]string{"list", "rulesets"}); err != nil {
		t.Fatalf("list rulesets failed: %v", err)
	}
	rsName := strings.TrimSpace(outLs.String())
	if !strings.HasPrefix(rsName, "imcrypt-") || len(rsName) != len("imcrypt-")+5 || strings.Contains(rsName, "bank") {
		t.Fatalf("expected imcrypt-<5-char-id> ruleset name, got %q", rsName)
	}
	// Rotating bank1.example.com must derive a 16-char password obeying the imported Imcrypt ruleset!
	aImRot, outImRot, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aImRot.Run([]string{"bank1.example.com", "--rotate", "-p"}); err != nil {
		t.Fatalf("rotate imported imcrypt site failed: %v", err)
	}
	rotPW := strings.TrimSpace(outImRot.String())
	if len(rotPW) != 16 {
		t.Fatalf("expected 16-char password from imported Imcrypt ruleset, got %q (len=%d)", rotPW, len(rotPW))
	}

	// 4. Unsupported file lists supported formats alphabetically + GitHub issues URL.
	badFile := filepath.Join(dir, "random.txt")
	_ = os.WriteFile(badFile, []byte("hello world"), 0o600)
	aBad, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	err = aBad.Run([]string{"import", badFile})
	if err == nil || !strings.Contains(err.Error(), "Supported export formats:") || !strings.Contains(err.Error(), "https://github.com/jacoblockett/voidpass/issues") {
		t.Fatalf("unexpected unsupported file error: %v", err)
	}
}

func TestMessageFormattingAndExitCodes(t *testing.T) {
	var buf bytes.Buffer
	code := PrintError(&buf, noticef("no custom rulesets found"))
	if code != 0 {
		t.Fatalf("expected exit 0 for NoticeError, got %d", code)
	}
	if strings.Contains(buf.String(), "error:") || !strings.Contains(buf.String(), "No custom rulesets found.") {
		t.Fatalf("unexpected formatted notice: %q", buf.String())
	}

	buf.Reset()
	code = PrintError(&buf, errors.New("corrupt store file"))
	if code != 1 {
		t.Fatalf("expected exit 1 for true error, got %d", code)
	}
	if strings.Contains(buf.String(), "error:") || !strings.Contains(buf.String(), "Corrupt store file.") {
		t.Fatalf("unexpected formatted error: %q", buf.String())
	}
}
