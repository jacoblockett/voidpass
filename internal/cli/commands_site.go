package cli

import (
	"errors"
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
		acct := ""
		if len(pos) >= 2 {
			acct = normalize.Account(pos[1])
		}
		return pos[0], acct, nil
	}
	addr, err := a.Prompter.Address(question)
	if err != nil {
		return "", "", err
	}
	return addr, "", nil
}

func (a *App) promptSavedPasswordCLI(allowBack bool) (string, error) {
	step := 0
	for {
		switch step {
		case 0:
			a.setBackEnabled(allowBack)
			printWarning(a.Stderr, shortSavedPasswordWarning)
			ok, err := a.Prompter.Confirm("Store a fixed password on disk for this site?", shortSavedPasswordWarning)
			if err != nil {
				return "", err
			}
			if !ok {
				return "", noticef("password was not saved to disk")
			}
			step = 1
		case 1:
			a.setBackEnabled(true)
			pw, err := a.Prompter.Secret("Enter the password to save for this site:", warnStyle.Render(shortSavedPasswordWarning))
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			return pw, err
		}
	}
}

func (a *App) cmdCreateSite(args []string) error {
	fs := pflag.NewFlagSet("create site", pflag.ContinueOnError)

	var (
		nameFlag     string
		rulesetName  string
		expiresFlag  string
		usernameFlag string
		emailFlag    string
		noteFlag     string
		recoveryList []string
		totpFlag     string
		savePassword bool
	)
	fs.StringVar(&nameFlag, "name", "", "site profile name")
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "rotation interval (e.g. 90d, 3mo)")
	fs.StringVarP(&usernameFlag, "username", "u", "", "site username")
	fs.StringVarP(&emailFlag, "email", "m", "", "site email address")
	fs.StringVarP(&noteFlag, "note", "n", "", "encrypted note (prefix @path to read from file)")
	fs.StringArrayVarP(&recoveryList, "recovery", "c", nil, "2FA recovery codes (comma-separated or repeatable)")
	fs.StringVarP(&totpFlag, "totp", "t", "", "TOTP secret or otpauth:// URI")
	fs.BoolVar(&savePassword, "save-password", false, "save an existing password for this site")
	a.configureFlagSet(
		fs,
		"vp create site <address> [username|email] [flags]",
		"Create an encrypted local profile for a site.",
		[]argDoc{
			{Name: "address", Desc: "Site domain, URL, IP address, or localhost."},
			{Name: "username|email", Desc: "Optional username or email to prefill."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedAddr := len(pos) == 0

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	anyFlag := fs.Changed("name") || fs.Changed("ruleset") || fs.Changed("expires") || fs.Changed("username") ||
		fs.Changed("email") || fs.Changed("note") || fs.Changed("recovery") ||
		fs.Changed("totp") || fs.Changed("save-password")
	interactiveEditor := !anyFlag && a.Prompter.IsInteractive()
	interactiveStep1 := interactiveEditor || savePassword

	var (
		rawAddr        string
		positionalAcct string
		normAddr       string
		editorState    ui.SitePromptInput
		editorInited   bool
		editorErr      string
		payload        crypto.EnvelopePayload
		boundRuleset   string
		masterPW       string
		kr             *store.Keyring
		lid            [crypto.LookupIDSize]byte
		label          string
	)

	step := 0
	if !promptedAddr {
		rawAddr = pos[0]
		if len(pos) >= 2 {
			positionalAcct = normalize.Account(pos[1])
		}
		normAddr, err = normalize.Address(rawAddr)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawAddr, positionalAcct, err = a.promptSiteAddress(nil, "Which site would you like to create a profile for?")
			if err != nil {
				return err
			}
			normAddr, err = normalize.Address(rawAddr)
			if err != nil {
				return err
			}
			editorInited = false
			editorErr = ""
			step = 1

		case 1:
			initName := strings.TrimSpace(nameFlag)
			initUser := strings.TrimSpace(usernameFlag)
			initEmail := strings.TrimSpace(emailFlag)
			if positionalAcct != "" && initName == "" && initUser == "" && initEmail == "" {
				if strings.Contains(positionalAcct, "@") {
					initEmail = positionalAcct
				} else {
					initUser = positionalAcct
				}
			}

			payload = crypto.EnvelopePayload{}
			boundRuleset = rulesetName
			if interactiveEditor {
				if !editorInited {
					editorState = ui.SitePromptInput{
						Name:     initName,
						Username: initUser,
						Email:    initEmail,
					}
					editorInited = true
				}
				a.setBackEnabled(a.backDepth > 0 || promptedAddr)
				edited, err := a.Prompter.SiteEditor(normAddr, editorState, sortedRulesetNames(st), editorErr)
				editorErr = ""
				if errors.Is(err, ui.ErrBack) {
					if promptedAddr {
						step = 0
						continue
					}
					return err
				}
				if err != nil {
					return err
				}
				editorState = edited
				boundRuleset = edited.Ruleset
				payload.Name = edited.Name
				payload.Expires = edited.Expires
				payload.Username = edited.Username
				payload.Email = edited.Email
				payload.SavedPassword = edited.SavedPassword
				payload.Note = edited.Note
				payload.RecoveryCodes = edited.RecoveryCodes
				payload.TOTP = edited.TOTP
			} else {
				if initName == "" && initUser == "" && initEmail == "" {
					return fmt.Errorf("at least one of --name, --username, or --email is required")
				}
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
				payload.Name = initName
				payload.Username = initUser
				payload.Email = initEmail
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
					savedPW, err := a.promptSavedPasswordCLI(a.backDepth > 0 || promptedAddr)
					if errors.Is(err, ui.ErrBack) {
						if promptedAddr {
							step = 0
							continue
						}
						return err
					}
					if err != nil {
						return err
					}
					payload.SavedPassword = savedPW
				}
			}
			step = 2

		case 2:
			a.setBackEnabled(a.backDepth > 0 || promptedAddr || interactiveStep1)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if interactiveStep1 {
					step = 1
					continue
				}
				if promptedAddr {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}

			kr, err = st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}

			rowKey := normalize.RowKey(normAddr, payload.Name, payload.Username, payload.Email)
			lid = kr.Primary.LookupID(rowKey)
			primary := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
			label = normalize.DisplayLabel(normAddr, primary)

			if st.HasRowForKey(kr, rowKey) {
				if interactiveEditor {
					editorErr = fmt.Sprintf("A site profile for %s already exists.", label)
					step = 1
					continue
				}
				return fmt.Errorf("a site profile for %s already exists", label)
			}
			step = 3
		}
	}

	payload.SiteTag = kr.Primary.SiteTag(normAddr)

	var rotSalt [crypto.RotSaltSize]byte
	if err := crypto.RandomBytes(rotSalt[:]); err != nil {
		return err
	}
	if err := st.UpsertSite(kr, lid, rotSalt, a.now().Unix(), boundRuleset, payload); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Created site profile for %s.\n", label)
	return nil
}

func (a *App) cmdGetSite(args []string) error {
	fs := pflag.NewFlagSet("get site", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp get site <address> [profile|username|email]",
		"Display stored metadata for a site profile.",
		[]argDoc{
			{Name: "address", Desc: "Site domain, URL, IP address, or localhost."},
			{Name: "profile|username|email", Desc: "Optional profile name, username, or email."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedAddr := len(pos) == 0

	var (
		rawAddr         string
		explicitAccount string
		normAddr        string
		st              *store.Store
		exists          bool
		kr              *store.Keyring
		row             *store.Row
		payload         crypto.EnvelopePayload
		found           bool
		err             error
	)

	step := 0
	if !promptedAddr {
		rawAddr = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normAddr, err = normalize.Address(rawAddr)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawAddr, explicitAccount, err = a.promptSiteAddress(nil, "Which site would you like to inspect?")
			if err != nil {
				return err
			}
			normAddr, err = normalize.Address(rawAddr)
			if err != nil {
				return err
			}
			step = 1

		case 1:
			st, _, exists, err = a.loadStoreIfExists()
			if err != nil {
				return err
			}
			if !exists {
				return noticef("no site info stored for %s", normalize.DisplayLabel(normAddr, explicitAccount))
			}
			a.setBackEnabled(a.backDepth > 0 || promptedAddr)
			masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedAddr {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}
			kr, err = st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}
			step = 2

		case 2:
			a.setBackEnabled(true)
			_, _, row, payload, _, found, err = a.resolveSiteSelection(st, kr, normAddr, explicitAccount, false)
			if errors.Is(err, ui.ErrBack) {
				step = 1
				continue
			}
			if err != nil {
				return err
			}
			step = 3
		}
	}

	if !found {
		return noticef("no site info stored for %s", normalize.DisplayLabel(normAddr, explicitAccount))
	}

	a.renderSiteInfo(normAddr, row, payload)
	return nil
}

func (a *App) cmdUpdateSite(args []string) error {
	fs := pflag.NewFlagSet("update site", pflag.ContinueOnError)

	var (
		nameFlag           string
		clearName          bool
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
	fs.StringVar(&nameFlag, "name", "", "set site profile name")
	fs.BoolVar(&clearName, "clear-name", false, "clear stored profile name")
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
	a.configureFlagSet(
		fs,
		"vp update site <address> [profile|username|email] [flags]",
		"Update fields on an existing site profile.",
		[]argDoc{
			{Name: "address", Desc: "Site domain, URL, IP address, or localhost."},
			{Name: "profile|username|email", Desc: "Optional profile name, username, or email."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedAddr := len(pos) == 0

	anyFlag := fs.Changed("name") || fs.Changed("clear-name") ||
		fs.Changed("ruleset") || fs.Changed("expires") || fs.Changed("username") ||
		fs.Changed("clear-username") || fs.Changed("email") || fs.Changed("clear-email") ||
		fs.Changed("note") || fs.Changed("append-note") || fs.Changed("clear-note") ||
		fs.Changed("recovery") || fs.Changed("add-recovery") || fs.Changed("clear-recovery") ||
		fs.Changed("totp") || fs.Changed("clear-totp") || fs.Changed("clear-ruleset") ||
		fs.Changed("clear-expires") || fs.Changed("save-password") || fs.Changed("clear-saved-password")
	interactiveEditor := !anyFlag && a.Prompter.IsInteractive()

	st, storePath, exists, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	var (
		rawAddr         string
		explicitAccount string
		normAddr        string
		masterPW        string
		kr              *store.Keyring
		oldCredSeed     string
		oldPrimary      string
		oldRowKey       string
		existingRow     *store.Row
		oldPayload      crypto.EnvelopePayload
		dupIDs          [][crypto.LookupIDSize]byte
		rotSalt         [crypto.RotSaltSize]byte
		rotatedAt       int64
		boundRuleset    string
		payload         crypto.EnvelopePayload
		found           bool
		promptedAccount bool
		editorState     ui.SitePromptInput
		editorInited    bool
		editorErr       string
		newCredSeed     string
		newLID          [crypto.LookupIDSize]byte
		label           string
	)

	step := 0
	if !promptedAddr {
		rawAddr = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normAddr, err = normalize.Address(rawAddr)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 5 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawAddr, explicitAccount, err = a.promptSiteAddress(nil, "Which site would you like to update?")
			if err != nil {
				return err
			}
			normAddr, err = normalize.Address(rawAddr)
			if err != nil {
				return err
			}
			step = 1

		case 1:
			a.setBackEnabled(a.backDepth > 0 || promptedAddr)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedAddr {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}
			kr, err = st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}
			step = 2

		case 2:
			oldCredSeed = explicitAccount
			oldPrimary = explicitAccount
			oldRowKey = ""
			existingRow = nil
			oldPayload = crypto.EnvelopePayload{}
			dupIDs = nil
			found = false
			promptedAccount = false
			boundRuleset = ""
			payload = crypto.EnvelopePayload{}
			if exists {
				if explicitAccount == "" && len(st.FindSitesByAddress(kr, normAddr)) > 1 {
					promptedAccount = true
				}
				a.setBackEnabled(true)
				oldCredSeed, oldPrimary, existingRow, oldPayload, dupIDs, found, err = a.resolveSiteSelection(st, kr, normAddr, explicitAccount, false)
				if errors.Is(err, ui.ErrBack) {
					step = 1
					continue
				}
				if err != nil {
					return err
				}
				if found {
					rotSalt = existingRow.RotSalt
					rotatedAt = existingRow.RotatedAt
					boundRuleset = existingRow.Ruleset
					payload = oldPayload
					oldRowKey = normalize.RowKey(normAddr, oldPayload.Name, oldPayload.Username, oldPayload.Email)
				}
			}
			if !found {
				if err := crypto.RandomBytes(rotSalt[:]); err != nil {
					return err
				}
				rotatedAt = a.now().Unix()
				if explicitAccount != "" {
					if strings.Contains(explicitAccount, "@") {
						payload.Email = explicitAccount
					} else {
						payload.Username = explicitAccount
					}
				}
			}
			editorInited = false
			editorErr = ""
			step = 3

		case 3:
			if interactiveEditor {
				if !editorInited {
					editorState = ui.SitePromptInput{
						Name:          payload.Name,
						Ruleset:       boundRuleset,
						Expires:       payload.Expires,
						Username:      payload.Username,
						Email:         payload.Email,
						SavedPassword: payload.SavedPassword,
						Note:          payload.Note,
						RecoveryCodes: payload.RecoveryCodes,
						TOTP:          payload.TOTP,
					}
					editorInited = true
				}
				a.setBackEnabled(true)
				edited, err := a.Prompter.SiteEditor(normalize.DisplayLabel(normAddr, oldPrimary), editorState, sortedRulesetNames(st), editorErr)
				editorErr = ""
				if errors.Is(err, ui.ErrBack) {
					if promptedAccount {
						step = 2
					} else {
						step = 1
					}
					continue
				}
				if err != nil {
					return err
				}
				editorState = edited
				boundRuleset = edited.Ruleset
				payload.Name = edited.Name
				payload.Expires = edited.Expires
				payload.Username = edited.Username
				payload.Email = edited.Email
				payload.SavedPassword = edited.SavedPassword
				payload.Note = edited.Note
				payload.RecoveryCodes = edited.RecoveryCodes
				payload.TOTP = edited.TOTP
			} else {
				if clearName {
					payload.Name = ""
				}
				if fs.Changed("name") {
					payload.Name = strings.TrimSpace(nameFlag)
				}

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
					savedPW, err := a.promptSavedPasswordCLI(true)
					if errors.Is(err, ui.ErrBack) {
						if promptedAccount {
							step = 2
						} else {
							step = 1
						}
						continue
					}
					if err != nil {
						return err
					}
					payload.SavedPassword = savedPW
				}
			}

			if normalize.Account(payload.Name) == "" && normalize.Account(payload.Username) == "" && normalize.Account(payload.Email) == "" {
				return fmt.Errorf("at least one of name, username, or email must be set")
			}

			newCredSeed = normalize.CredentialSeed(payload.Username, payload.Email)
			rowKey := normalize.RowKey(normAddr, payload.Name, payload.Username, payload.Email)
			newLID = kr.Primary.LookupID(rowKey)
			newPrimary := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
			label = normalize.DisplayLabel(normAddr, newPrimary)

			// Prevent silently overwriting a different existing profile on the same site.
			if found && existingRow != nil && oldRowKey != rowKey {
				if st.HasRowForKey(kr, rowKey) {
					if interactiveEditor {
						editorErr = fmt.Sprintf("A site profile for %s already exists.", label)
						continue
					}
					return fmt.Errorf("a site profile for %s already exists", label)
				}
			}
			step = 4

		case 4:
			// Guard: if updating an existing derived site changes ANYTHING that can
			// affect password generation (credentials or bound ruleset), warn first.
			credChanged := oldCredSeed != newCredSeed
			rulesetChanged := existingRow != nil && existingRow.Ruleset != boundRuleset
			if found && oldPayload.SavedPassword == "" && payload.SavedPassword == "" && (credChanged || rulesetChanged) {
				changedSummary := changedGenerationSummary(oldPayload, payload, existingRow.Ruleset, boundRuleset)
				currentPW, err := a.derivePasswordForRow(st, masterPW, normAddr, oldCredSeed, "", existingRow, oldPayload, true)
				if err != nil {
					return err
				}
				a.setBackEnabled(interactiveEditor)
				choice, err := a.Prompter.SeedChangeChoice(changedSummary)
				if errors.Is(err, ui.ErrBack) {
					if interactiveEditor {
						step = 3
						continue
					}
					return noticef("update canceled")
				}
				if err != nil {
					return err
				}
				switch choice {
				case "save":
					payload.SavedPassword = currentPW
				case "continue":
					if a.CopyToClipboard != nil {
						if err := a.CopyToClipboard(currentPW); err != nil {
							printWarning(a.Stderr, fmt.Sprintf("could not copy previous password to clipboard: %v", err))
						} else {
							fmt.Fprintln(a.Stderr, "Previous password copied to clipboard.")
						}
					}
				default:
					return noticef("update canceled")
				}
			}
			step = 5
		}
	}

	payload.SiteTag = kr.Primary.SiteTag(normAddr)

	if err := st.ChaffDuplicates(kr, dupIDs); err != nil {
		return err
	}
	if found && existingRow != nil && existingRow.LookupID != newLID {
		if err := st.ReplaceSiteKey(kr, existingRow.LookupID, newLID, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
			return err
		}
	} else {
		if err := st.UpsertSite(kr, newLID, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
			return err
		}
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated site profile for %s.\n", label)
	return nil
}

func changedGenerationSummary(oldP, newP crypto.EnvelopePayload, oldRS, newRS string) string {
	var parts []string
	if oldRS != newRS {
		parts = append(parts, "ruleset")
	}
	if normalize.Account(oldP.Username) != normalize.Account(newP.Username) {
		parts = append(parts, "username")
	}
	if normalize.Account(oldP.Email) != normalize.Account(newP.Email) {
		parts = append(parts, "email")
	}
	switch len(parts) {
	case 0:
		return "site settings"
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1]
	}
}

func (a *App) cmdDeleteSite(args []string) error {
	fs := pflag.NewFlagSet("delete site", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp delete site <address> [profile|username|email]",
		"Delete one or more local site profiles and overwrite their rows with chaff.",
		[]argDoc{
			{Name: "address", Desc: "Site domain, URL, IP address, or localhost."},
			{Name: "profile|username|email", Desc: "Optional profile name, username, or email."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedAddr := len(pos) == 0

	var (
		rawAddr         string
		explicitAccount string
		normAddr        string
		st              *store.Store
		storePath       string
		exists          bool
		kr              *store.Keyring
		err             error
	)

	type deleteTarget struct {
		lid    [crypto.LookupIDSize]byte
		dupIDs [][crypto.LookupIDSize]byte
		label  string
	}
	var targets []deleteTarget

	step := 0
	if !promptedAddr {
		rawAddr = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normAddr, err = normalize.Address(rawAddr)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawAddr, explicitAccount, err = a.promptSiteAddress(nil, "Which site would you like to delete?")
			if err != nil {
				return err
			}
			normAddr, err = normalize.Address(rawAddr)
			if err != nil {
				return err
			}
			step = 1

		case 1:
			st, storePath, exists, err = a.loadStoreIfExists()
			if err != nil {
				return err
			}
			if !exists {
				return noticef("no site info stored for %s", normalize.DisplayLabel(normAddr, explicitAccount))
			}
			a.setBackEnabled(a.backDepth > 0 || promptedAddr)
			masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedAddr {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}
			kr, err = st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}
			step = 2

		case 2:
			targets = nil
			if explicitAccount != "" {
				_, primary, row, _, dups, found, err := a.resolveSiteSelection(st, kr, normAddr, explicitAccount, false)
				if errors.Is(err, ui.ErrBack) {
					step = 1
					continue
				}
				if err != nil {
					return err
				}
				if !found {
					return noticef("no site info stored for %s", normalize.DisplayLabel(normAddr, explicitAccount))
				}
				targets = append(targets, deleteTarget{
					lid:    row.LookupID,
					dupIDs: dups,
					label:  normalize.DisplayLabel(normAddr, primary),
				})
				step = 3
				continue
			}

			matches := st.FindSitesByAddress(kr, normAddr)
			if len(matches) == 0 {
				return noticef("no site info stored for %s", normAddr)
			}
			if len(matches) == 1 {
				m := matches[0]
				primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				targets = append(targets, deleteTarget{
					lid:    m.Row.LookupID,
					dupIDs: m.DuplicateIDs,
					label:  normalize.DisplayLabel(normAddr, primary),
				})
				step = 3
				continue
			}

			if !a.Prompter.IsInteractive() {
				names := make([]string, len(matches))
				for i, m := range matches {
					names[i] = normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				}
				return noticef("multiple accounts exist for %s (%s); specify a username or email on the command line", normAddr, strings.Join(names, ", "))
			}

			options := make([]string, 0, len(matches))
			byOption := make(map[string]store.SiteMatch, len(matches))
			for _, m := range matches {
				opt := normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				options = append(options, opt)
				byOption[opt] = m
			}

			a.setBackEnabled(true)
			selected, err := a.Prompter.MultiSelect(
				fmt.Sprintf("Multiple accounts exist for %s. Select which accounts to delete:", normAddr),
				options,
			)
			if errors.Is(err, ui.ErrBack) {
				step = 1
				continue
			}
			if err != nil {
				return err
			}
			if len(selected) == 0 {
				return noticef("no accounts selected for deletion")
			}
			for _, opt := range selected {
				m := byOption[opt]
				primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				targets = append(targets, deleteTarget{
					lid:    m.Row.LookupID,
					dupIDs: m.DuplicateIDs,
					label:  normalize.DisplayLabel(normAddr, primary),
				})
			}
			step = 3
		}
	}

	deletedCount := 0
	for _, tgt := range targets {
		deleted, err := st.DeleteSite(kr, tgt.lid)
		if err != nil {
			return err
		}
		if err := st.ChaffDuplicates(kr, tgt.dupIDs); err != nil {
			return err
		}
		if deleted {
			deletedCount++
		}
	}
	if deletedCount == 0 {
		return noticef("no site info stored for %s", normAddr)
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	if deletedCount == 1 {
		fmt.Fprintf(a.Stdout, "Deleted site profile for %s.\n", targets[0].label)
	} else {
		fmt.Fprintf(a.Stdout, "Deleted %d site profiles for %s.\n", deletedCount, normAddr)
	}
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
