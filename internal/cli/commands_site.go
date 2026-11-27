package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/totp"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

const shortSavedPasswordWarning = "Not recommended. Stores a password on disk until rotated."

func (a *App) promptSiteAddress(pos []string, question string) (string, string, error) {
	if len(pos) >= 1 {
		prof := ""
		if len(pos) >= 2 {
			prof = normalize.Profile(pos[1])
		}
		return pos[0], prof, nil
	}
	addr, err := a.Prompter.Address(question)
	if err != nil {
		return "", "", err
	}
	return addr, "", nil
}

func (a *App) promptSavedPasswordCLI() (string, error) {
	printWarning(a.Stderr, shortSavedPasswordWarning)
	ok, err := a.Prompter.Confirm("Store a fixed password on disk for this site?", shortSavedPasswordWarning)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", noticef("password was not saved to disk")
	}
	return a.Prompter.Secret("Enter the password to save for this site:", warnStyle.Render(shortSavedPasswordWarning))
}

func (a *App) cmdCreateSite(args []string) error {
	fs := pflag.NewFlagSet("create site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		rulesetName  string
		expiresFlag  string
		usernameFlag string
		emailFlag    string
		noteFlag     string
		recoveryList []string
		totpFlag     string
		savePassword bool
	)
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "rotation interval (e.g. 90d, 3mo)")
	fs.StringVarP(&usernameFlag, "username", "u", "", "site username")
	fs.StringVarP(&emailFlag, "email", "m", "", "site email address")
	fs.StringVarP(&noteFlag, "note", "n", "", "encrypted note (prefix @path to read from file)")
	fs.StringArrayVarP(&recoveryList, "recovery", "c", nil, "2FA recovery codes (comma-separated or repeatable)")
	fs.StringVarP(&totpFlag, "totp", "t", "", "TOTP secret or otpauth:// URI")
	fs.BoolVar(&savePassword, "save-password", false, "save an existing password for this site")

	if err := fs.Parse(args); err != nil {
		return err
	}

	rawAddr, profile, err := a.promptSiteAddress(fs.Args(), "Which site would you like to create a recipe for?")
	if err != nil {
		return err
	}
	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	anyFlag := fs.Changed("ruleset") || fs.Changed("expires") || fs.Changed("username") ||
		fs.Changed("email") || fs.Changed("note") || fs.Changed("recovery") ||
		fs.Changed("totp") || fs.Changed("save-password")

	var payload crypto.EnvelopePayload
	if !anyFlag && a.Prompter.IsInteractive() {
		initial := ui.SitePromptInput{Profile: profile}
		edited, err := a.Prompter.SiteEditor(normAddr, initial, sortedRulesetNames(st), profile == "")
		if err != nil {
			return err
		}
		profile = edited.Profile
		rulesetName = edited.Ruleset
		payload.Expires = edited.Expires
		payload.Username = edited.Username
		payload.Email = edited.Email
		payload.SavedPassword = edited.SavedPassword
		payload.Note = edited.Note
		payload.RecoveryCodes = edited.RecoveryCodes
		payload.TOTP = edited.TOTP
	} else {
		if rulesetName != "" {
			if _, ok := st.Rulesets[rulesetName]; !ok {
				return fmt.Errorf("ruleset %q not found", rulesetName)
			}
		}
		if expiresFlag != "" {
			sp, err := duration.Parse(expiresFlag)
			if err != nil {
				return err
			}
			payload.Expires = sp.String()
		}
		payload.Username = strings.TrimSpace(usernameFlag)
		payload.Email = strings.TrimSpace(emailFlag)
		if noteFlag != "" {
			noteText, err := resolveNoteInput(noteFlag)
			if err != nil {
				return err
			}
			payload.Note = noteText
		}
		payload.RecoveryCodes = parseRecoveryFlags(recoveryList)
		if totpFlag != "" {
			if _, err := totp.Parse(totpFlag); err != nil {
				return err
			}
			payload.TOTP = strings.TrimSpace(totpFlag)
		}
		if savePassword {
			savedPW, err := a.promptSavedPasswordCLI()
			if err != nil {
				return err
			}
			payload.SavedPassword = savedPW
		}
	}

	key := normalize.Key(normAddr, profile)
	label := normalize.DisplayLabel(normAddr, profile)

	masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
	if err != nil {
		return err
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	lid := keys.LookupID(key)
	if _, _, exists := st.FindRow(lid); exists {
		return fmt.Errorf("site %s already exists", label)
	}

	payload.SiteTag = keys.SiteTag(normAddr)
	payload.Profile = profile

	var rotSalt [crypto.RotSaltSize]byte
	if err := crypto.RandomBytes(rotSalt[:]); err != nil {
		return err
	}
	if err := st.UpsertSite(keys, lid, rotSalt, a.now().Unix(), rulesetName, payload); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Created site recipe for %s.\n", label)
	return nil
}

func (a *App) cmdGetSite(args []string) error {
	fs := pflag.NewFlagSet("get site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}

	rawAddr, explicitProfile, err := a.promptSiteAddress(fs.Args(), "Which site would you like to inspect?")
	if err != nil {
		return err
	}
	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local recipe stored for %s", normalize.DisplayLabel(normAddr, explicitProfile))
	}

	masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
	if err != nil {
		return err
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	profile, row, payload, found, err := a.resolveSiteSelection(st, keys, normAddr, explicitProfile, false)
	if err != nil {
		return err
	}
	if !found {
		return noticef("no local recipe stored for %s", normalize.DisplayLabel(normAddr, explicitProfile))
	}

	a.renderSiteInfo(normAddr, profile, row, payload)
	return nil
}

func (a *App) cmdUpdateSite(args []string) error {
	fs := pflag.NewFlagSet("update site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		rulesetName        string
		expiresFlag        string
		usernameFlag       string
		clearUsername      bool
		emailFlag          string
		clearEmail         bool
		noteFlag           string
		appendNote         string
		clearNote          bool
		recoveryList       []string
		addRecovery        []string
		clearRecovery      bool
		totpFlag           string
		clearTOTP          bool
		clearRuleset       bool
		clearExpires       bool
		savePassword       bool
		clearSavedPassword bool
	)
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "set rotation interval")
	fs.StringVarP(&usernameFlag, "username", "u", "", "set site username")
	fs.BoolVar(&clearUsername, "clear-username", false, "clear stored username")
	fs.StringVarP(&emailFlag, "email", "m", "", "set site email address")
	fs.BoolVar(&clearEmail, "clear-email", false, "clear stored email address")
	fs.StringVarP(&noteFlag, "note", "n", "", "replace note (prefix @path to read from file)")
	fs.StringVar(&appendNote, "append-note", "", "append text (or @path) to existing note")
	fs.BoolVar(&clearNote, "clear-note", false, "clear stored note")
	fs.StringArrayVarP(&recoveryList, "recovery", "c", nil, "replace 2FA recovery codes")
	fs.StringArrayVar(&addRecovery, "add-recovery", nil, "append 2FA recovery codes")
	fs.BoolVar(&clearRecovery, "clear-recovery", false, "clear all 2FA recovery codes")
	fs.StringVarP(&totpFlag, "totp", "t", "", "set TOTP secret or otpauth:// URI")
	fs.BoolVar(&clearTOTP, "clear-totp", false, "clear stored TOTP secret")
	fs.BoolVar(&clearRuleset, "clear-ruleset", false, "unbind custom ruleset (revert to default)")
	fs.BoolVar(&clearExpires, "clear-expires", false, "clear expiration interval")
	fs.BoolVar(&savePassword, "save-password", false, "save an existing password for this site")
	fs.BoolVar(&clearSavedPassword, "clear-saved-password", false, "delete saved password and revert to derived generation")

	if err := fs.Parse(args); err != nil {
		return err
	}

	rawAddr, explicitProfile, err := a.promptSiteAddress(fs.Args(), "Which site would you like to update?")
	if err != nil {
		return err
	}
	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	st, storePath, exists, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
	if err != nil {
		return err
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	var (
		profile      = explicitProfile
		rotSalt      [crypto.RotSaltSize]byte
		rotatedAt    int64
		boundRuleset string
		payload      crypto.EnvelopePayload
		found        bool
	)

	if exists {
		var row *store.Row
		profile, row, payload, found, err = a.resolveSiteSelection(st, keys, normAddr, explicitProfile, false)
		if err != nil {
			return err
		}
		if found {
			rotSalt = row.RotSalt
			rotatedAt = row.RotatedAt
			boundRuleset = row.Ruleset
		}
	}
	if !found {
		if err := crypto.RandomBytes(rotSalt[:]); err != nil {
			return err
		}
		rotatedAt = a.now().Unix()
	}

	anyFlag := fs.Changed("ruleset") || fs.Changed("expires") || fs.Changed("username") ||
		fs.Changed("clear-username") || fs.Changed("email") || fs.Changed("clear-email") ||
		fs.Changed("note") || fs.Changed("append-note") || fs.Changed("clear-note") ||
		fs.Changed("recovery") || fs.Changed("add-recovery") || fs.Changed("clear-recovery") ||
		fs.Changed("totp") || fs.Changed("clear-totp") || fs.Changed("clear-ruleset") ||
		fs.Changed("clear-expires") || fs.Changed("save-password") || fs.Changed("clear-saved-password")

	if !anyFlag && a.Prompter.IsInteractive() {
		initial := ui.SitePromptInput{
			Profile:       profile,
			Ruleset:       boundRuleset,
			Expires:       payload.Expires,
			Username:      payload.Username,
			Email:         payload.Email,
			SavedPassword: payload.SavedPassword,
			Note:          payload.Note,
			RecoveryCodes: payload.RecoveryCodes,
			TOTP:          payload.TOTP,
		}
		edited, err := a.Prompter.SiteEditor(normalize.DisplayLabel(normAddr, profile), initial, sortedRulesetNames(st), !found)
		if err != nil {
			return err
		}
		if !found {
			profile = edited.Profile
		}
		boundRuleset = edited.Ruleset
		payload.Expires = edited.Expires
		payload.Username = edited.Username
		payload.Email = edited.Email
		payload.SavedPassword = edited.SavedPassword
		payload.Note = edited.Note
		payload.RecoveryCodes = edited.RecoveryCodes
		payload.TOTP = edited.TOTP
	} else {
		if clearRuleset {
			boundRuleset = ""
		}
		if fs.Changed("ruleset") {
			if rulesetName != "" {
				if _, ok := st.Rulesets[rulesetName]; !ok {
					return fmt.Errorf("ruleset %q not found", rulesetName)
				}
			}
			boundRuleset = rulesetName
		}

		if clearExpires {
			payload.Expires = ""
		}
		if fs.Changed("expires") {
			sp, err := duration.Parse(expiresFlag)
			if err != nil {
				return err
			}
			payload.Expires = sp.String()
		}

		if clearUsername {
			payload.Username = ""
		}
		if fs.Changed("username") {
			payload.Username = strings.TrimSpace(usernameFlag)
		}

		if clearEmail {
			payload.Email = ""
		}
		if fs.Changed("email") {
			payload.Email = strings.TrimSpace(emailFlag)
		}

		if clearNote {
			payload.Note = ""
		}
		if fs.Changed("note") {
			txt, err := resolveNoteInput(noteFlag)
			if err != nil {
				return err
			}
			payload.Note = txt
		}
		if fs.Changed("append-note") {
			txt, err := resolveNoteInput(appendNote)
			if err != nil {
				return err
			}
			if payload.Note == "" {
				payload.Note = txt
			} else {
				payload.Note = payload.Note + "\n" + txt
			}
		}

		if clearRecovery {
			payload.RecoveryCodes = nil
		}
		if fs.Changed("recovery") {
			payload.RecoveryCodes = parseRecoveryFlags(recoveryList)
		}
		if fs.Changed("add-recovery") {
			payload.RecoveryCodes = append(payload.RecoveryCodes, parseRecoveryFlags(addRecovery)...)
		}

		if clearTOTP {
			payload.TOTP = ""
		}
		if fs.Changed("totp") {
			if _, err := totp.Parse(totpFlag); err != nil {
				return err
			}
			payload.TOTP = strings.TrimSpace(totpFlag)
		}

		if clearSavedPassword {
			payload.SavedPassword = ""
		}
		if savePassword {
			savedPW, err := a.promptSavedPasswordCLI()
			if err != nil {
				return err
			}
			payload.SavedPassword = savedPW
		}
	}

	key := normalize.Key(normAddr, profile)
	label := normalize.DisplayLabel(normAddr, profile)
	lid := keys.LookupID(key)
	payload.SiteTag = keys.SiteTag(normAddr)
	payload.Profile = profile

	if err := st.UpsertSite(keys, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated site recipe for %s.\n", label)
	return nil
}

func (a *App) cmdDeleteSite(args []string) error {
	fs := pflag.NewFlagSet("delete site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}

	rawAddr, explicitProfile, err := a.promptSiteAddress(fs.Args(), "Which site would you like to delete?")
	if err != nil {
		return err
	}
	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local recipe stored for %s", normalize.DisplayLabel(normAddr, explicitProfile))
	}

	masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
	if err != nil {
		return err
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	profile, _, _, found, err := a.resolveSiteSelection(st, keys, normAddr, explicitProfile, false)
	if err != nil {
		return err
	}
	label := normalize.DisplayLabel(normAddr, profile)
	if !found {
		return noticef("no local recipe stored for %s", label)
	}

	lid := keys.LookupID(normalize.Key(normAddr, profile))
	deleted, err := st.DeleteSite(keys, lid)
	if err != nil {
		return err
	}
	if !deleted {
		return noticef("no local recipe stored for %s", label)
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Deleted local recipe for %s (reverted to stateless derivation).\n", label)
	return nil
}

func resolveNoteInput(raw string) (string, error) {
	if strings.HasPrefix(raw, "@") && len(raw) > 1 {
		b, err := os.ReadFile(raw[1:])
		if err != nil {
			return "", fmt.Errorf("read note file %q: %w", raw[1:], err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return raw, nil
}

func parseRecoveryFlags(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}
