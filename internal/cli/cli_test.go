package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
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
	secretQueue      []string
	masterPrompts    []string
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
	targetPrompts    [][2]string
	targetValue      string
	inputValue       string
	inputErr         error
	rulesetBuilderFn func(string, *ruleset.Ruleset) (ruleset.Ruleset, error)
	profileEditOut   ui.ProfilePromptInput
	profileEditHook  func(createRuleset func() (string, error)) (ui.ProfilePromptInput, error)
}

func (p *testPrompter) IsInteractive() bool { return p.interactive }
func (p *testPrompter) MasterPassword(prompt string) (string, error) {
	p.masterPrompts = append(p.masterPrompts, prompt)
	return p.pw, nil
}
func (p *testPrompter) Secret(string, string) (string, error) {
	if len(p.secretQueue) > 0 {
		next := p.secretQueue[0]
		p.secretQueue = p.secretQueue[1:]
		return next, nil
	}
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
func (p *testPrompter) Target(title, desc string) (string, error) {
	p.targetPrompts = append(p.targetPrompts, [2]string{title, desc})
	if p.targetValue != "" {
		return p.targetValue, nil
	}
	return "example.com", nil
}
func (p *testPrompter) Input(title string, validate func(string) error) (string, error) {
	if p.inputErr != nil {
		return "", p.inputErr
	}
	if p.inputValue != "" {
		if validate != nil {
			if err := validate(p.inputValue); err != nil {
				return "", err
			}
		}
		return p.inputValue, nil
	}
	return "", nil
}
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
func (p *testPrompter) RulesetBuilder(name string, initial *ruleset.Ruleset) (ruleset.Ruleset, error) {
	if p.rulesetBuilderFn != nil {
		return p.rulesetBuilderFn(name, initial)
	}
	return ruleset.DefaultRuleset(), nil
}
func (p *testPrompter) ProfileEditor(_ string, _ ui.ProfilePromptInput, _ []string, _ string, createRuleset func() (string, error)) (ui.ProfilePromptInput, error) {
	if p.profileEditHook != nil {
		return p.profileEditHook(createRuleset)
	}
	return p.profileEditOut, nil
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

	// 5. Update profile with email, note (@file + append), recovery codes, and TOTP.
	// Adding an email when username is already set changes the combined (username, email) credential seed,
	// so the password-change choice dialog triggers.
	notePath := filepath.Join(dir, "note.txt")
	_ = os.WriteFile(notePath, []byte("Studio A"), 0o600)
	app5, _, _, copiedOld5, p5 := newTestApp(t, storePath, "hunter2-master", tExpired)
	p5.seedChangeChoice = "continue"
	if err := app5.Run([]string{
		"update", "profile", "example.com", "admin",
		"-m", "admin@example.com",
		"-n", "@" + notePath,
		"--append-note", "Room 42",
		"-c", "AAAA-1111,BBBB-2222",
		"--add-recovery", "CCCC-3333",
		"-t", "JBSWY3DPEHPK3PXP",
	}); err != nil {
		t.Fatalf("update profile failed: %v", err)
	}
	if len(p5.seedChangeFields) != 1 || p5.seedChangeFields[0] != "email" || *copiedOld5 != pwAdmin {
		t.Fatalf("expected email seed change prompt copying old password, fields=%v copied=%q", p5.seedChangeFields, *copiedOld5)
	}

	// 6. Pull individual fields via root flags (even querying by email finds the username-seeded row).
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
	errDecline := aDecline.Run([]string{"update", "profile", "example.com", "admin", "--save-password"})
	var notice *NoticeError
	if !errors.As(errDecline, &notice) {
		t.Fatalf("expected NoticeError when declining --save-password, got %v", errDecline)
	}

	aSave, _, _, _, pSave := newTestApp(t, storePath, "hunter2-master", tExpired)
	pSave.confirm = true
	pSave.savedPW = "LegacyPass!99"
	if err := aSave.Run([]string{"update", "profile", "example.com", "admin", "--save-password"}); err != nil {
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
	if !strings.Contains(errRot.String(), "Password for profile example.com [admin/admin@example.com] has been rotated.") {
		t.Fatalf("expected rotation confirmation notice, got %q", errRot.String())
	}

	// 8. Multi-profile discovery: create second profile by email under example.com,
	// then run `vp example.com` interactively -> prompts with profile labels.
	aStudio2, _, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStudio2.Run([]string{"create", "profile", "example.com", "-m", "studio2@example.com", "-n", "Room 2"}); err != nil {
		t.Fatalf("create second profile failed: %v", err)
	}

	aPick, outPick, _, _, pPick := newTestApp(t, storePath, "hunter2-master", tExpired)
	pPick.interactive = true
	pPick.selectChoice = "studio2@example.com"
	if err := aPick.Run([]string{"example.com", "-n", "-p"}); err != nil {
		t.Fatalf("multi-profile pick failed: %v", err)
	}
	if strings.TrimSpace(outPick.String()) != "Room 2" {
		t.Fatalf("expected Room 2, got %q", outPick.String())
	}
	if len(pPick.selectCalls) != 1 || !strings.Contains(pPick.selectCalls[0], "Multiple profiles exist for example.com") {
		t.Fatalf("expected multi-profile prompt, got calls: %v", pPick.selectCalls)
	}

	// 8b. Password derivation with multiple profiles also offers "Don't use a stored profile".
	aNoAcct, outNoAcct, _, _, pNoAcct := newTestApp(t, storePath, "hunter2-master", tExpired)
	pNoAcct.interactive = true
	pNoAcct.selectChoice = unnamedStatelessChoice
	if err := aNoAcct.Run([]string{"example.com", "-p"}); err != nil {
		t.Fatalf("multi-profile 'Don't use a stored profile' derive failed: %v", err)
	}
	if strings.TrimSpace(outNoAcct.String()) != pwDefault {
		t.Fatalf("expected stateless default password %q, got %q", pwDefault, strings.TrimSpace(outNoAcct.String()))
	}
	if len(pNoAcct.selectOptions) != 1 || pNoAcct.selectOptions[0][len(pNoAcct.selectOptions[0])-1] != unnamedStatelessChoice {
		t.Fatalf("expected %q in multi-profile options, got %v", unnamedStatelessChoice, pNoAcct.selectOptions)
	}

	// 9. Multi-select delete profile removes all selected profiles in one operation.
	aDelMulti, outDelMulti, _, _, pDelMulti := newTestApp(t, storePath, "hunter2-master", tExpired)
	pDelMulti.interactive = true
	pDelMulti.multiChoice = []string{"admin (admin@example.com)", "studio2@example.com"}
	if err := aDelMulti.Run([]string{"rm", "profile", "example.com"}); err != nil {
		t.Fatalf("multi-select delete profile failed: %v", err)
	}
	if len(pDelMulti.multiCalls) != 1 || !strings.Contains(outDelMulti.String(), "Deleted 2 profiles for example.com.") || strings.Contains(outDelMulti.String(), "stateless") {
		t.Fatalf("expected clean multi-select delete of 2 profiles, calls=%v out=%q", pDelMulti.multiCalls, outDelMulti.String())
	}
	aStatelessAgain, outAgain, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStatelessAgain.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outAgain.String()) != pwAdmin {
		t.Fatalf("after deleting profile, expected stateless %q, got %q", pwAdmin, strings.TrimSpace(outAgain.String()))
	}

	// 10. Esc exit in interactive root menu returns nil cleanly.
	aEsc, _, _, _, pEsc := newTestApp(t, storePath, "hunter2-master", tExpired)
	pEsc.rootErr = ui.ErrExit
	if err := aEsc.Run(nil); err != nil {
		t.Fatalf("expected clean exit on ui.ErrExit, got %v", err)
	}
}

func TestUnifiedProfileTargetsDualLookupAndSubcommandPurity(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)

	// 1. Stateless plain profile names (case-insensitive, whitespace-collapsed) leave no store on disk.
	a1, out1, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a1.Run([]string{"Steam", "-p"}); err != nil {
		t.Fatalf("stateless plain name 'Steam' failed: %v", err)
	}
	pwSteam := strings.TrimSpace(out1.String())
	if len(pwSteam) != 12 {
		t.Fatalf("expected 12-char Steam password, got %q", pwSteam)
	}
	a2, out2, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a2.Run([]string{"  Home   Wi-Fi ", "-p"}); err != nil {
		t.Fatalf("stateless multi-word name failed: %v", err)
	}
	a3, out3, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a3.Run([]string{"home wi-fi", "-p"}); err != nil {
		t.Fatalf("stateless lowercase name failed: %v", err)
	}
	if strings.TrimSpace(out2.String()) != strings.TrimSpace(out3.String()) {
		t.Fatalf("expected canonical plain names to match: %q vs %q", out2.String(), out3.String())
	}
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("stateless plain profile name must not create store")
	}

	// 2. Subcommand purity: reserved top-level command names cannot be created as profile targets,
	// while top-level subcommands remain pure.
	for _, reserved := range []string{"store", "create", "import", "help", "version", "-bad"} {
		aRes, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
		if err := aRes.Run([]string{"create", "profile", reserved, "-n", "nope"}); err == nil {
			t.Fatalf("expected reserved/flag target %q to be rejected", reserved)
		}
	}
	// Even with -- separator, reserved command names are rejected as targets.
	aDash, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aDash.Run([]string{"--", "store", "-p"}); err == nil {
		t.Fatalf("expected 'vp -- store' to reject reserved command name")
	}

	// 3. Create, read, update, rotate, and delete a URL-less profile with no extra username/email/name required.
	aCreateWifi, outCW, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aCreateWifi.Run([]string{"create", "profile", "Home Wi-Fi", "-n", "living room router"}); err != nil {
		t.Fatalf("create URL-less profile failed: %v", err)
	}
	if !strings.Contains(outCW.String(), "Created profile for home wi-fi.") {
		t.Fatalf("unexpected create output: %q", outCW.String())
	}
	aGetWifi, outGW, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGetWifi.Run([]string{"get", "profile", "Home Wi-Fi"}); err != nil {
		t.Fatalf("get URL-less profile failed: %v", err)
	}
	if !strings.Contains(outGW.String(), "Profile  home wi-fi\n") || !strings.Contains(outGW.String(), "Note     living room router\n") {
		t.Fatalf("unexpected get URL-less profile output:\n%s", outGW.String())
	}
	aDelWifi, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aDelWifi.Run([]string{"delete", "profile", "Home Wi-Fi"}); err != nil {
		t.Fatalf("delete URL-less profile failed: %v", err)
	}

	// 4. Dual lookup consistency: create bank.example.com with --label "Bank Personal" -u alice.
	// Querying by URL ("bank.example.com") OR by encrypted Label ("Bank Personal") must derive the exact
	// same password, and rotate/update/delete via Label must operate on the exact same row.
	aBank, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aBank.Run([]string{"create", "profile", "bank.example.com", "--label", "Bank Personal", "-u", "alice", "-n", "v1"}); err != nil {
		t.Fatalf("create bank profile failed: %v", err)
	}

	aByURL, outByURL, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aByURL.Run([]string{"bank.example.com", "-p"}); err != nil {
		t.Fatalf("lookup by URL failed: %v", err)
	}
	pwByURL := strings.TrimSpace(outByURL.String())

	aByName, outByName, _, _, pByName := newTestApp(t, storePath, "master-pw", now)
	pByName.interactive = true
	if err := aByName.Run([]string{"Bank Personal", "-p"}); err != nil {
		t.Fatalf("lookup by Name failed: %v", err)
	}
	pwByName := strings.TrimSpace(outByName.String())
	if pwByName != pwByURL {
		t.Fatalf("lookup by Name derived %q, want same password as URL %q", pwByName, pwByURL)
	}
	if len(pByName.selectCalls) != 0 {
		t.Fatalf("exact Name match should not prompt for stateless fallback, got %v", pByName.selectCalls)
	}

	// Rotate via encrypted Name updates the exact same row so URL lookup immediately sees the rotated password.
	aRotName, outRotName, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aRotName.Run([]string{"Bank Personal", "--rotate", "-p"}); err != nil {
		t.Fatalf("rotate by Name failed: %v", err)
	}
	pwRotated := strings.TrimSpace(outRotName.String())
	if pwRotated == pwByURL {
		t.Fatalf("expected rotated password to differ from %q", pwByURL)
	}

	aCheckURL, outCheckURL, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aCheckURL.Run([]string{"bank.example.com", "-p"}); err != nil {
		t.Fatalf("URL lookup after Name rotate failed: %v", err)
	}
	if strings.TrimSpace(outCheckURL.String()) != pwRotated {
		t.Fatalf("URL lookup after Name rotate got %q, want %q", strings.TrimSpace(outCheckURL.String()), pwRotated)
	}

	// Update via Name updates the same row (no duplicate orphaned row created).
	aUpdName, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aUpdName.Run([]string{"update", "profile", "Bank Personal", "-n", "v2-via-name"}); err != nil {
		t.Fatalf("update by Name failed: %v", err)
	}
	aNoteURL, outNoteURL, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aNoteURL.Run([]string{"bank.example.com", "-n", "-p"}); err != nil {
		t.Fatalf("note lookup by URL failed: %v", err)
	}
	if strings.TrimSpace(outNoteURL.String()) != "v2-via-name" {
		t.Fatalf("note = %q, want v2-via-name", strings.TrimSpace(outNoteURL.String()))
	}

	// Delete via Name removes the row so URL lookup reports not found.
	aDelName, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aDelName.Run([]string{"delete", "profile", "Bank Personal"}); err != nil {
		t.Fatalf("delete by Name failed: %v", err)
	}
	aGone, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	var notice *NoticeError
	if err := aGone.Run([]string{"bank.example.com", "--info"}); !errors.As(err, &notice) {
		t.Fatalf("expected bank.example.com to be gone after delete by Name, got %v", err)
	}

	// 5. Importing a URL-less named login from CSV works end-to-end and is queryable by profile name.
	csvPath := filepath.Join(dir, "generic.csv")
	csvData := "name,url,username,password,note\nHome Wi-Fi,,routeradmin,WifiSecret!42,closet\n"
	if err := os.WriteFile(csvPath, []byte(csvData), 0o600); err != nil {
		t.Fatal(err)
	}
	aImp, outImp, _, _, pImp := newTestApp(t, storePath, "master-pw", now)
	pImp.confirm = true
	if err := aImp.Run([]string{"import", csvPath}); err != nil {
		t.Fatalf("import URL-less CSV failed: %v", err)
	}
	if !strings.Contains(outImp.String(), "Imported 1 profile.") {
		t.Fatalf("unexpected import summary: %q", outImp.String())
	}
	aWifiPW, outWifiPW, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aWifiPW.Run([]string{"Home Wi-Fi", "-p"}); err != nil {
		t.Fatalf("query imported URL-less profile failed: %v", err)
	}
	if strings.TrimSpace(outWifiPW.String()) != "WifiSecret!42" {
		t.Fatalf("imported Wi-Fi password = %q, want WifiSecret!42", strings.TrimSpace(outWifiPW.String()))
	}
}

func TestSeedChangeChoicesOnUsernameEmailUpdate(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Create profile with email old@corp.com
	a1, _, _, _, _ := newTestApp(t, storePath, "master", now)
	if err := a1.Run([]string{"create", "profile", "corp.example.com", "-m", "old@corp.com"}); err != nil {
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
	err := aCancel.Run([]string{"update", "profile", "corp.example.com", "old@corp.com", "-m", "new@corp.com"})
	var notice *NoticeError
	if !errors.As(err, &notice) || len(pCancel.seedChangeFields) != 1 || pCancel.seedChangeFields[0] != "email" {
		t.Fatalf("expected cancel NoticeError for email change, got err=%v fields=%v", err, pCancel.seedChangeFields)
	}

	// Case 2: Continue copies previous password to clipboard immediately and switches seed to new@corp.com.
	aCont, _, _, copiedPrev, pCont := newTestApp(t, storePath, "master", now)
	pCont.seedChangeChoice = "continue"
	if err := aCont.Run([]string{"update", "profile", "corp.example.com", "old@corp.com", "-m", "new@corp.com"}); err != nil {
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

	// Case 3: Save preserves current password as saved password when adding a username.
	aSaveChoice, _, _, _, pSaveChoice := newTestApp(t, storePath, "master", now)
	pSaveChoice.seedChangeChoice = "save"
	if err := aSaveChoice.Run([]string{"update", "profile", "corp.example.com", "new@corp.com", "-u", "jsmith"}); err != nil {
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

	// Verify get ruleset uses aligned Name / Length / Charset / Same-char max / At least.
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

	// Verify --info on unknown profile returns NoticeError (no stateless info block).
	aNoInfo, _, _, _, _ := newTestApp(t, storeA, "master", now)
	errNoInfo := aNoInfo.Run([]string{"unknown.example.com", "--info"})
	var notice *NoticeError
	if !errors.As(errNoInfo, &notice) {
		t.Fatalf("expected NoticeError for --info on unstored profile, got %v", errNoInfo)
	}

	// Verify Label-only profile is allowed, Profile line has no parenthetical, and Label does not affect password derivation.
	a3, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a3.Run([]string{"create", "profile", "mybank.example.com", "--label", "Primary", "-r", "bank", "-n", "line one\nline two", "-c", "AAA-111,BBB-222"}); err != nil {
		t.Fatalf("create profile failed: %v", err)
	}
	aGetProfile, outGetProfile, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGetProfile.Run([]string{"get", "profile", "mybank.example.com"}); err != nil {
		t.Fatalf("get profile failed: %v", err)
	}
	profileOut := outGetProfile.String()
	if strings.Contains(profileOut, "Last rotated") ||
		strings.Contains(profileOut, "mybank.example.com (") ||
		!strings.Contains(profileOut, "Profile         mybank.example.com\n") ||
		!strings.Contains(profileOut, "Label           Primary\n") ||
		!strings.Contains(profileOut, "Note            line one\n                line two") ||
		!strings.Contains(profileOut, "Recovery codes  AAA-111\n                BBB-222") {
		t.Fatalf("unexpected aligned profile info output:\n%s", profileOut)
	}

	// Changing a profile's ruleset triggers the password-change warning and copies the previous password.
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
	errChRS := aChRS.Run([]string{"update", "profile", "mybank.example.com", "Primary", "--clear-ruleset"})
	if !errors.As(errChRS, &notice) || len(pChRS.seedChangeFields) != 1 || pChRS.seedChangeFields[0] != "ruleset" {
		t.Fatalf("expected ruleset-change warning, got err=%v fields=%v", errChRS, pChRS.seedChangeFields)
	}
	_ = copiedBeforeRS

	// Verify two github.com profiles: (admin) and (admin + admin@example.com) coexist without conflict.
	aGH1, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGH1.Run([]string{"create", "profile", "github.com", "-u", "admin"}); err != nil {
		t.Fatalf("create github admin failed: %v", err)
	}
	aGH2, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := aGH2.Run([]string{"create", "profile", "github.com", "-u", "admin", "-m", "admin@example.com"}); err != nil {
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

	// Verify subcommand --help prints full usage + Arguments + Flags with nil error.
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

	// Device A independently creates its own store + profiles.
	a1, _, _, _, _ := newTestApp(t, storeA, "master-pw", t1)
	if err := a1.Run([]string{"create", "profile", "alpha.example.com", "-u", "alice", "-n", "from-A"}); err != nil {
		t.Fatalf("create profile on A failed: %v", err)
	}
	aDup, _, _, _, _ := newTestApp(t, storeA, "master-pw", t1)
	if err := aDup.Run([]string{"create", "profile", "shared.example.com", "-u", "sam", "-n", "old-A"}); err != nil {
		t.Fatalf("create shared profile on A failed: %v", err)
	}

	// Device B independently creates its own store (different global_salt) + profiles + newer shared profile.
	b1, _, _, _, _ := newTestApp(t, storeB, "master-pw", t2)
	if err := b1.Run([]string{"create", "profile", "beta.example.com", "-u", "bob", "-n", "from-B"}); err != nil {
		t.Fatalf("create profile on B failed: %v", err)
	}
	bDup, _, _, _, _ := newTestApp(t, storeB, "master-pw", t2)
	if err := bDup.Run([]string{"create", "profile", "shared.example.com", "-u", "sam", "-n", "newer-B"}); err != nil {
		t.Fatalf("create shared profile on B failed: %v", err)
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

	// Wrong master password must NOT see imported beta profile.
	aWrong, _, _, _, _ := newTestApp(t, storeA, "different-master", t2)
	if err := aWrong.Run([]string{"beta.example.com", "-n", "-p"}); err == nil {
		t.Fatalf("expected wrong master password to find no profile for beta.example.com")
	}

	// Updating imported beta profile must migrate cleanly without false self-collision.
	aUpd, _, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aUpd.Run([]string{"update", "profile", "beta.example.com", "-n", "updated-on-A"}); err != nil {
		t.Fatalf("update imported beta profile failed: %v", err)
	}
	aGetB2, outGetB2, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aGetB2.Run([]string{"beta.example.com", "-n", "-p"}); err != nil {
		t.Fatalf("read updated beta note failed: %v", err)
	}
	if strings.TrimSpace(outGetB2.String()) != "updated-on-A" {
		t.Fatalf("updated beta note = %q, want updated-on-A", strings.TrimSpace(outGetB2.String()))
	}

	// Deleting overlapping shared.example.com must chaff BOTH primary and extra-salt copies so old-A does not resurrect.
	aDel, _, _, _, _ := newTestApp(t, storeA, "master-pw", t2)
	if err := aDel.Run([]string{"delete", "profile", "shared.example.com"}); err != nil {
		t.Fatalf("delete shared profile failed: %v", err)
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
	if err := aPre.Run([]string{"create", "profile", "github.com", "--label", "GitHub", "-m", "alice@example.com", "-n", "keep-me"}); err != nil {
		t.Fatalf("create existing profile failed: %v", err)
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
	if !strings.Contains(errCancel.String(), "Detected Bitwarden export.") ||
		!strings.Contains(errCancel.String(), "Warning: Importing from external password managers encrypts and saves your passwords to the VoidPass store.") ||
		strings.Contains(errCancel.String(), "Retained fields:") {
		t.Fatalf("unexpected import warning / preview on stderr: %q", errCancel.String())
	}

	// 2. Confirming import imports Reddit, skips existing GitHub + non-login Passport, and writes vp_import_failed.csv.
	aImp, outImp, errImp, _, prompterImp := newTestApp(t, storePath, "master-pw", now)
	prompterImp.confirm = true
	if err := aImp.Run([]string{"import", csvPath}); err != nil {
		t.Fatalf("external import failed: %v", err)
	}
	if len(prompterImp.masterPrompts) != 1 || prompterImp.masterPrompts[0] != "Enter your VoidPass master password to encrypt imported profiles:" {
		t.Fatalf("unexpected import master password prompt: %v", prompterImp.masterPrompts)
	}
	failedPath := filepath.Join(dir, "vp_import_failed.csv")
	if !strings.Contains(outImp.String(), "Imported 1 profile. 2 items failed; see "+failedPath) {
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

	// Verify Reddit returns legacy saved password, email, note + folder + custom field, and live TOTP.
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

	// Rotating imported Reddit clears saved password and switches to derived password.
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
	if !strings.Contains(errIm.String(), "Detected Imcrypt export.") {
		t.Fatalf("expected Imcrypt detection message: %q", errIm.String())
	}
	if !strings.Contains(outIm.String(), "Imported 2 profiles and 1 ruleset.") {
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
	// Rotating bank1.example.com must derive a 16-char password obeying the imported Imcrypt ruleset.
	aImRot, outImRot, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aImRot.Run([]string{"bank1.example.com", "--rotate", "-p"}); err != nil {
		t.Fatalf("rotate imported imcrypt profile failed: %v", err)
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

func TestListProfilesAndUpdateMaster(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	// Setup: custom ruleset + 3 profiles (derived with ruleset, rotated derived, and saved password).
	aRS, _, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aRS.Run([]string{"create", "ruleset", "bank", "-l", "16", "-c", "alnum"}); err != nil {
		t.Fatal(err)
	}
	aP1, _, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aP1.Run([]string{"create", "profile", "bank.example.com", "--label", "Bank Personal", "-u", "alice", "-r", "bank"}); err != nil {
		t.Fatal(err)
	}
	aP2, _, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aP2.Run([]string{"github.com", "jdoe", "--rotate"}); err != nil {
		t.Fatal(err)
	}
	aP3, _, _, _, p3 := newTestApp(t, storePath, "old-master", now)
	p3.confirm = true
	p3.savedPW = "LegacyWifi!99"
	if err := aP3.Run([]string{"create", "profile", "Home Wi-Fi", "--save-password"}); err != nil {
		t.Fatal(err)
	}

	// Capture original derived passwords before master password change.
	aBankOrig, outBankOrig, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aBankOrig.Run([]string{"bank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	bankOrigPW := strings.TrimSpace(outBankOrig.String())

	aGHOrig, outGHOrig, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aGHOrig.Run([]string{"github.com", "jdoe", "-p"}); err != nil {
		t.Fatal(err)
	}
	ghOrigPW := strings.TrimSpace(outGHOrig.String())

	// 1. Non-interactive `vp list profiles` prints all decrypted profiles sorted cleanly.
	aListNonInt, outList, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aListNonInt.Run([]string{"list", "profiles"}); err != nil {
		t.Fatalf("vp list profiles failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(outList.String()), "\n")
	if len(lines) != 3 ||
		lines[0] != "bank.example.com (Bank Personal) [alice]" ||
		lines[1] != "github.com [jdoe]" ||
		lines[2] != "home wi-fi" {
		t.Fatalf("unexpected vp list profiles output:\n%s", outList.String())
	}

	// 2. Interactive `vp ls profiles` selects a profile and copies its password immediately.
	aListInt, _, _, copiedList, pListInt := newTestApp(t, storePath, "old-master", now)
	pListInt.interactive = true
	pListInt.selectChoice = "bank.example.com (Bank Personal) [alice]"
	if err := aListInt.Run([]string{"ls", "profiles"}); err != nil {
		t.Fatalf("interactive vp ls profiles failed: %v", err)
	}
	if *copiedList != bankOrigPW {
		t.Fatalf("interactive list profiles copied %q, want %q", *copiedList, bankOrigPW)
	}

	// 3. `vp update master` cancel leaves store untouched and displays exact warning.
	aUpdCancel, _, errUpdCancel, _, pCancel := newTestApp(t, storePath, "old-master", now)
	pCancel.confirm = false
	var notice *NoticeError
	if err := aUpdCancel.Run([]string{"update", "master"}); !errors.As(err, &notice) {
		t.Fatalf("expected cancel NoticeError, got %v", err)
	}
	if !strings.Contains(errUpdCancel.String(), "Changing your master password triggers an encryption seed reroll, requiring your current derived passwords to be saved to the VoidPass store in order to preserve them.") {
		t.Fatalf("unexpected update master warning: %q", errUpdCancel.String())
	}

	// 4. `vp update master` with wrong current master password aborts without modifying store.
	aUpdWrong, _, _, _, pWrong := newTestApp(t, storePath, "wrong-master", now)
	pWrong.confirm = true
	if err := aUpdWrong.Run([]string{"update", "master"}); err == nil {
		t.Fatalf("expected error on wrong current master password")
	}

	// 5. `vp update master` with mismatched confirmation aborts without modifying store.
	aUpdMismatch, _, _, _, pMismatch := newTestApp(t, storePath, "old-master", now)
	pMismatch.confirm = true
	pMismatch.secretQueue = []string{"new-master", "typo-master"}
	if err := aUpdMismatch.Run([]string{"update", "master"}); err == nil {
		t.Fatalf("expected error on mismatched new master password")
	}

	// 6. Happy path `vp update master` re-encrypts all 3 profiles under "new-master".
	aUpd, outUpd, _, _, pUpd := newTestApp(t, storePath, "old-master", now)
	pUpd.confirm = true
	pUpd.secretQueue = []string{"new-master", "new-master"}
	if err := aUpd.Run([]string{"update", "master"}); err != nil {
		t.Fatalf("vp update master failed: %v", err)
	}
	if strings.TrimSpace(outUpd.String()) != "Updated master password for 3 profiles." {
		t.Fatalf("unexpected update master stdout: %q", outUpd.String())
	}

	// Old master password can no longer list any profiles in the store.
	aListOld, _, _, _, _ := newTestApp(t, storePath, "old-master", now)
	if err := aListOld.Run([]string{"list", "profiles"}); !errors.As(err, &notice) {
		t.Fatalf("expected no profiles found with old master password, got %v", err)
	}

	// New master password preserves ALL 3 passwords (bank derived, github rotated, wifi saved).
	aBankNew, outBankNew, _, _, _ := newTestApp(t, storePath, "new-master", now)
	if err := aBankNew.Run([]string{"Bank Personal", "-p"}); err != nil {
		t.Fatalf("bank lookup with new master failed: %v", err)
	}
	if strings.TrimSpace(outBankNew.String()) != bankOrigPW {
		t.Fatalf("bank password after master update = %q, want %q", strings.TrimSpace(outBankNew.String()), bankOrigPW)
	}

	aGHNew, outGHNew, _, _, _ := newTestApp(t, storePath, "new-master", now)
	if err := aGHNew.Run([]string{"github.com", "jdoe", "-p"}); err != nil {
		t.Fatalf("github lookup with new master failed: %v", err)
	}
	if strings.TrimSpace(outGHNew.String()) != ghOrigPW {
		t.Fatalf("github password after master update = %q, want %q", strings.TrimSpace(outGHNew.String()), ghOrigPW)
	}

	aWifiNew, outWifiNew, _, _, _ := newTestApp(t, storePath, "new-master", now)
	if err := aWifiNew.Run([]string{"Home Wi-Fi", "-p"}); err != nil {
		t.Fatalf("wifi lookup with new master failed: %v", err)
	}
	if strings.TrimSpace(outWifiNew.String()) != "LegacyWifi!99" {
		t.Fatalf("wifi password after master update = %q, want LegacyWifi!99", strings.TrimSpace(outWifiNew.String()))
	}

	// Rotating bank.example.com under new-master clears saved password and derives a fresh 16-char ruleset password.
	aRotNew, outRotNew, _, _, _ := newTestApp(t, storePath, "new-master", now)
	if err := aRotNew.Run([]string{"bank.example.com", "--rotate", "-p"}); err != nil {
		t.Fatalf("rotate bank after master update failed: %v", err)
	}
	rotPW := strings.TrimSpace(outRotNew.String())
	if rotPW == bankOrigPW || len(rotPW) != 16 {
		t.Fatalf("expected fresh 16-char rotated password under new-master, got %q", rotPW)
	}
}

func TestProfileTargetPromptAndLegacyNameFlagCompatibility(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	// 1. Interactive `vp create profile` prompts with the updated title and example description.
	aCreateInt, _, _, _, pInt := newTestApp(t, storePath, "master-pw", now)
	pInt.interactive = true
	pInt.targetValue = "Steam"
	pInt.profileEditOut = ui.ProfilePromptInput{Label: "Gaming", Username: "player1"}
	if err := aCreateInt.Run([]string{"create", "profile"}); err != nil {
		t.Fatalf("interactive create profile failed: %v", err)
	}
	if len(pInt.targetPrompts) != 1 ||
		pInt.targetPrompts[0][0] != "Enter a website, URL, or name for this profile:" ||
		pInt.targetPrompts[0][1] != "e.g. github.com, Steam, Home Wi-Fi" {
		t.Fatalf("unexpected create target prompts: %+v", pInt.targetPrompts)
	}

	// Verify stored profile renders `Label` in `get profile` and derives identically by target or label.
	aGet, outGet, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGet.Run([]string{"get", "profile", "Steam"}); err != nil {
		t.Fatalf("get profile failed: %v", err)
	}
	if !strings.Contains(outGet.String(), "Label     Gaming\n") {
		t.Fatalf("expected Label row in get profile output:\n%s", outGet.String())
	}

	// 2. Legacy --name / --clear-name remain functional aliases and match --label / --clear-label.
	aLegacy, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aLegacy.Run([]string{"create", "profile", "legacy.example.com", "--name", "LegacyLabel", "-u", "alice"}); err != nil {
		t.Fatalf("create profile with legacy --name failed: %v", err)
	}
	aLegacyGet, outLegacyGet, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aLegacyGet.Run([]string{"get", "profile", "legacy.example.com"}); err != nil {
		t.Fatalf("get legacy profile failed: %v", err)
	}
	if !strings.Contains(outLegacyGet.String(), "Label     LegacyLabel\n") {
		t.Fatalf("expected Label row for legacy --name profile:\n%s", outLegacyGet.String())
	}
	aLegacyDeriveByTarget, outDeriveTarget, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aLegacyDeriveByTarget.Run([]string{"legacy.example.com", "-p"}); err != nil {
		t.Fatalf("derive by target failed: %v", err)
	}
	aLegacyDeriveByLabel, outDeriveLabel, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aLegacyDeriveByLabel.Run([]string{"LegacyLabel", "-p"}); err != nil {
		t.Fatalf("derive by legacy label failed: %v", err)
	}
	if outDeriveTarget.String() != outDeriveLabel.String() {
		t.Fatalf("derived password mismatch: target=%q label=%q", outDeriveTarget.String(), outDeriveLabel.String())
	}
	aClearLegacy, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aClearLegacy.Run([]string{"update", "profile", "legacy.example.com", "--clear-name"}); err != nil {
		t.Fatalf("update profile with legacy --clear-name failed: %v", err)
	}
	aAfterClear, outAfterClear, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aAfterClear.Run([]string{"get", "profile", "legacy.example.com"}); err != nil {
		t.Fatalf("get profile after --clear-name failed: %v", err)
	}
	if strings.Contains(outAfterClear.String(), "Label") {
		t.Fatalf("expected Label cleared after --clear-name:\n%s", outAfterClear.String())
	}

	// 3. Help text lists --label / --clear-label and hides legacy --name / --clear-name.
	for _, cmd := range [][]string{{"create", "profile", "--help"}, {"update", "profile", "--help"}} {
		aHelp, outHelp, _, _, _ := newTestApp(t, storePath, "master-pw", now)
		if err := aHelp.Run(cmd); err != nil {
			t.Fatalf("help %v failed: %v", cmd, err)
		}
		helpText := outHelp.String()
		if !strings.Contains(helpText, "--label") {
			t.Fatalf("expected --label in help for %v:\n%s", cmd, helpText)
		}
		if strings.Contains(helpText, "--name") || strings.Contains(helpText, "--clear-name") {
			t.Fatalf("did not expect hidden --name/--clear-name in help for %v:\n%s", cmd, helpText)
		}
		if cmd[0] == "update" && !strings.Contains(helpText, "--clear-label") {
			t.Fatalf("expected --clear-label in update help:\n%s", helpText)
		}
	}
}

func TestFormatVersionBuildInfoFallback(t *testing.T) {
	origVer := Version
	origRead := readBuildInfo
	defer func() {
		Version = origVer
		readBuildInfo = origRead
	}()

	// Explicit ldflags Version overrides build info.
	Version = "1.1.0"
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}, true
	}
	if got := FormatVersion(); got != "VoidPass v1.1.0" {
		t.Fatalf("explicit Version FormatVersion() = %q, want %q", got, "VoidPass v1.1.0")
	}

	// Default "dev" falls back to go install module version from debug.BuildInfo.
	Version = "dev"
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "v1.1.0"}}, true
	}
	if got := FormatVersion(); got != "VoidPass v1.1.0" {
		t.Fatalf("build info fallback FormatVersion() = %q, want %q", got, "VoidPass v1.1.0")
	}

	// Local unversioned builds ("(devel)", empty, or unavailable) remain "VoidPass dev".
	for _, tc := range []struct {
		name string
		fn   func() (*debug.BuildInfo, bool)
	}{
		{
			name: "devel",
			fn: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true
			},
		},
		{
			name: "empty",
			fn: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: ""}}, true
			},
		},
		{
			name: "unavailable",
			fn: func() (*debug.BuildInfo, bool) {
				return nil, false
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Version = "dev"
			readBuildInfo = tc.fn
			if got := FormatVersion(); got != "VoidPass dev" {
				t.Fatalf("FormatVersion() = %q, want %q", got, "VoidPass dev")
			}
		})
	}
}

func TestOnTheFlyRulesetCreationInProfileEditor(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

	// 1. Create profile interactively when store has 0 rulesets, create "site-rule" on the fly, and bind it.
	aCreate, _, _, _, pCreate := newTestApp(t, storePath, "master-pw", now)
	pCreate.interactive = true
	pCreate.targetValue = "example.com"
	pCreate.inputValue = "site-rule"
	pCreate.rulesetBuilderFn = func(name string, _ *ruleset.Ruleset) (ruleset.Ruleset, error) {
		if name != "site-rule" {
			t.Fatalf("RulesetBuilder got name %q, want site-rule", name)
		}
		return ruleset.InferMinimalDefaults(ruleset.Ruleset{
			AtLeastConstraints: []ruleset.IterationConstraint{
				{Type: "ALC", Iterations: 3, Charset: ruleset.PresetNumeric},
				{Type: "ALC", Iterations: 4, Charset: ruleset.PresetAlpha},
			},
		})
	}
	pCreate.profileEditHook = func(createRuleset func() (string, error)) (ui.ProfilePromptInput, error) {
		if createRuleset == nil {
			t.Fatalf("expected createRuleset callback in ProfileEditor")
		}
		createdName, err := createRuleset()
		if err != nil {
			return ui.ProfilePromptInput{}, err
		}
		return ui.ProfilePromptInput{Ruleset: createdName, Username: "alice"}, nil
	}
	if err := aCreate.Run([]string{"create", "profile"}); err != nil {
		t.Fatalf("interactive create profile with on-the-fly ruleset failed: %v", err)
	}

	// Verify profile bound "site-rule" and derived password has inferred length 7.
	aInfo, outInfo, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aInfo.Run([]string{"get", "profile", "example.com"}); err != nil {
		t.Fatalf("get profile failed: %v", err)
	}
	if !strings.Contains(outInfo.String(), "Ruleset   site-rule\n") {
		t.Fatalf("expected Ruleset site-rule in profile info:\n%s", outInfo.String())
	}
	aDerive, outDerive, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aDerive.Run([]string{"example.com", "-p"}); err != nil {
		t.Fatalf("derive failed: %v", err)
	}
	if len(strings.TrimSpace(outDerive.String())) != 7 {
		t.Fatalf("expected 7-char password from inferred ruleset, got %q", strings.TrimSpace(outDerive.String()))
	}

	// 2. Backing out from on-the-fly ruleset creation does not save a ruleset.
	aBack, _, _, _, pBack := newTestApp(t, storePath, "master-pw", now)
	pBack.interactive = true
	pBack.inputErr = ui.ErrBack
	pBack.profileEditHook = func(createRuleset func() (string, error)) (ui.ProfilePromptInput, error) {
		if _, err := createRuleset(); !errors.Is(err, ui.ErrBack) {
			t.Fatalf("expected ui.ErrBack from canceled ruleset creation, got %v", err)
		}
		return ui.ProfilePromptInput{Ruleset: "site-rule", Username: "alice"}, nil
	}
	if err := aBack.Run([]string{"create", "profile", "other.example.com"}); err != nil {
		t.Fatalf("create profile after canceled ruleset creation failed: %v", err)
	}

	// 3. Update profile interactively and create "upd-rule" on the fly.
	aUpd, _, _, _, pUpd := newTestApp(t, storePath, "master-pw", now)
	pUpd.interactive = true
	pUpd.inputValue = "upd-rule"
	pUpd.seedChangeChoice = "continue"
	pUpd.rulesetBuilderFn = func(name string, _ *ruleset.Ruleset) (ruleset.Ruleset, error) {
		return ruleset.Ruleset{Length: 10, Charset: ruleset.PresetAlnum}, nil
	}
	pUpd.profileEditHook = func(createRuleset func() (string, error)) (ui.ProfilePromptInput, error) {
		createdName, err := createRuleset()
		if err != nil {
			return ui.ProfilePromptInput{}, err
		}
		return ui.ProfilePromptInput{Ruleset: createdName, Username: "alice"}, nil
	}
	if err := aUpd.Run([]string{"update", "profile", "example.com"}); err != nil {
		t.Fatalf("interactive update profile with on-the-fly ruleset failed: %v", err)
	}

	aListRS, outListRS, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aListRS.Run([]string{"list", "rulesets"}); err != nil {
		t.Fatalf("list rulesets failed: %v", err)
	}
	if strings.TrimSpace(outListRS.String()) != "site-rule\nupd-rule" {
		t.Fatalf("unexpected rulesets list:\n%s", outListRS.String())
	}
}

func TestCreateRulesetFlagInferenceAndValidation(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)

	// 1. Both -l and -c omitted with -a 3:numeric -a 4:alpha -> length 7, Alphanumeric.
	a1, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a1.Run([]string{"create", "ruleset", "inferred", "-a", "3:numeric", "-a", "4:alpha"}); err != nil {
		t.Fatalf("create ruleset inferred failed: %v", err)
	}
	aGet1, outGet1, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGet1.Run([]string{"get", "ruleset", "inferred"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outGet1.String(), "Length    7\n") || !strings.Contains(outGet1.String(), "Charset   Alphanumeric\n") {
		t.Fatalf("unexpected inferred ruleset output:\n%s", outGet1.String())
	}

	// 2. -l 10 with -c omitted -> length 10, Alphanumeric.
	a2, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a2.Run([]string{"create", "ruleset", "len-only", "-l", "10", "-a", "3:numeric", "-a", "4:alpha"}); err != nil {
		t.Fatalf("create ruleset len-only failed: %v", err)
	}
	aGet2, outGet2, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGet2.Run([]string{"get", "ruleset", "len-only"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outGet2.String(), "Length    10\n") || !strings.Contains(outGet2.String(), "Charset   Alphanumeric\n") {
		t.Fatalf("unexpected len-only ruleset output:\n%s", outGet2.String())
	}

	// 3. -c alnum-symbols with -l omitted and overlapping ALCs -> length 4, Alphanumeric + symbols.
	a3, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a3.Run([]string{"create", "ruleset", "cs-only", "-c", "alnum-symbols", "-a", "2:upper", "-a", "4:alpha"}); err != nil {
		t.Fatalf("create ruleset cs-only failed: %v", err)
	}
	aGet3, outGet3, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGet3.Run([]string{"get", "ruleset", "cs-only"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outGet3.String(), "Length    4\n") || !strings.Contains(outGet3.String(), "Charset   Alphanumeric + symbols\n") {
		t.Fatalf("unexpected cs-only ruleset output:\n%s", outGet3.String())
	}

	// 4. Bare -s 2 binds to the inferred Alphanumeric charset.
	a4, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := a4.Run([]string{"create", "ruleset", "with-scm", "-a", "3:numeric", "-a", "4:alpha", "-s", "2"}); err != nil {
		t.Fatalf("create ruleset with-scm failed: %v", err)
	}
	aGet4, outGet4, _, _, _ := newTestApp(t, storePath, "master-pw", now)
	if err := aGet4.Run([]string{"get", "ruleset", "with-scm"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outGet4.String(), "Same-char max  2 of Alphanumeric\n") {
		t.Fatalf("expected bare -s 2 bound to Alphanumeric:\n%s", outGet4.String())
	}

	// 5. Error cases: missing required fields or mismatches.
	errCases := [][]string{
		{"create", "ruleset", "bad1", "-l", "16"},
		{"create", "ruleset", "bad2", "-c", "alnum"},
		{"create", "ruleset", "bad3", "-x", "2:symbols"},
		{"create", "ruleset", "bad4", "-l", "5", "-a", "3:numeric", "-a", "4:alpha"},
		{"create", "ruleset", "bad5", "-c", "numeric", "-a", "4:alpha"},
	}
	for _, args := range errCases {
		aErr, _, _, _, _ := newTestApp(t, storePath, "master-pw", now)
		if err := aErr.Run(args); err == nil {
			t.Fatalf("expected error for %v, got nil", args)
		}
	}
}
