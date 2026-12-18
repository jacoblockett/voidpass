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

const (
	shortSavedPasswordWarning = "Not recommended. Stores a password on disk until rotated."
	profileTargetExampleDesc  = "e.g. github.com, Steam, Home Wi-Fi"
)

func (a *App) promptProfileTarget(pos []string, question, description string) (string, string, error) {
	if len(pos) >= 1 {
		acct := ""
		if len(pos) >= 2 {
			acct = normalize.Account(pos[1])
		}
		return pos[0], acct, nil
	}
	target, err := a.Prompter.Target(question, description)
	if err != nil {
		return "", "", err
	}
	return target, "", nil
}

func (a *App) promptSavedPasswordCLI(allowBack bool) (string, error) {
	step := 0
	for {
		switch step {
		case 0:
			a.setBackEnabled(allowBack)
			printWarning(a.Stderr, shortSavedPasswordWarning)
			ok, err := a.Prompter.Confirm("Store a fixed password on disk for this profile?", shortSavedPasswordWarning)
			if err != nil {
				return "", err
			}
			if !ok {
				return "", noticef("password was not saved to disk")
			}
			step = 1
		case 1:
			a.setBackEnabled(true)
			pw, err := a.Prompter.Secret("Enter the password to save for this profile:", warnStyle.Render(shortSavedPasswordWarning))
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			return pw, err
		}
	}
}

func (a *App) cmdCreateProfile(args []string) error {
	fs := pflag.NewFlagSet("create profile", pflag.ContinueOnError)

	var (
		labelFlag    string
		rulesetName  string
		expiresFlag  string
		usernameFlag string
		emailFlag    string
		noteFlag     string
		recoveryList []string
		totpFlag     string
		savePassword bool
	)
	fs.StringVar(&labelFlag, "label", "", "optional profile label")
	fs.StringVar(&labelFlag, "name", "", "optional profile label")
	_ = fs.MarkHidden("name")
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "rotation interval (e.g. 90d, 3mo)")
	fs.StringVarP(&usernameFlag, "username", "u", "", "profile username")
	fs.StringVarP(&emailFlag, "email", "m", "", "profile email address")
	fs.StringVarP(&noteFlag, "note", "n", "", "encrypted note (prefix @path to read from file)")
	fs.StringArrayVarP(&recoveryList, "recovery", "c", nil, "2FA recovery codes (comma-separated or repeatable)")
	fs.StringVarP(&totpFlag, "totp", "t", "", "TOTP secret or otpauth:// URI")
	fs.BoolVar(&savePassword, "save-password", false, "save an existing password for this profile")
	a.configureFlagSet(
		fs,
		"vp create profile <profile> [username|email] [flags]",
		"Create an encrypted local profile.",
		[]argDoc{
			{Name: "profile", Desc: "Profile name, domain, URL, IP address, or localhost."},
			{Name: "username|email", Desc: "Optional username or email to prefill."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedTarget := len(pos) == 0

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	anyFlag := fs.Changed("label") || fs.Changed("name") || fs.Changed("ruleset") || fs.Changed("expires") || fs.Changed("username") ||
		fs.Changed("email") || fs.Changed("note") || fs.Changed("recovery") ||
		fs.Changed("totp") || fs.Changed("save-password")
	interactiveEditor := !anyFlag && a.Prompter.IsInteractive()
	interactiveStep1 := interactiveEditor || savePassword

	var (
		rawTarget      string
		positionalAcct string
		normTarget     string
		editorState    ui.ProfilePromptInput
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
	if !promptedTarget {
		rawTarget = pos[0]
		if len(pos) >= 2 {
			positionalAcct = normalize.Account(pos[1])
		}
		normTarget, err = normalize.Target(rawTarget)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawTarget, positionalAcct, err = a.promptProfileTarget(nil, "Enter a website, URL, or name for this profile:", profileTargetExampleDesc)
			if err != nil {
				return err
			}
			normTarget, err = normalize.Target(rawTarget)
			if err != nil {
				return err
			}
			editorInited = false
			editorErr = ""
			step = 1

		case 1:
			initLabel := strings.TrimSpace(labelFlag)
			initUser := strings.TrimSpace(usernameFlag)
			initEmail := strings.TrimSpace(emailFlag)
			if positionalAcct != "" && initLabel == "" && initUser == "" && initEmail == "" {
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
					editorState = ui.ProfilePromptInput{
						Label:    initLabel,
						Username: initUser,
						Email:    initEmail,
					}
					editorInited = true
				}
				a.setBackEnabled(a.backDepth > 0 || promptedTarget)
				edited, err := a.Prompter.ProfileEditor(normTarget, editorState, sortedRulesetNames(st), editorErr, func() (string, error) {
					return a.createRulesetInteractive(st, storePath)
				})
				editorErr = ""
				if errors.Is(err, ui.ErrBack) {
					if promptedTarget {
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
				payload.Name = edited.Label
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
				payload.Name = initLabel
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
					savedPW, err := a.promptSavedPasswordCLI(a.backDepth > 0 || promptedTarget)
					if errors.Is(err, ui.ErrBack) {
						if promptedTarget {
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
			a.setBackEnabled(a.backDepth > 0 || promptedTarget || interactiveStep1)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if interactiveStep1 {
					step = 1
					continue
				}
				if promptedTarget {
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

			rowKey := normalize.RowKey(normTarget, payload.Name, payload.Username, payload.Email)
			lid = kr.Primary.LookupID(rowKey)
			primary := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
			label = normalize.DisplayLabel(normTarget, primary)

			if st.HasRowForKey(kr, rowKey) {
				if interactiveEditor {
					editorErr = fmt.Sprintf("A profile for %s already exists.", label)
					step = 1
					continue
				}
				return fmt.Errorf("a profile for %s already exists", label)
			}
			step = 3
		}
	}

	payload.SiteTag = kr.Primary.ProfileTag(normTarget)
	payload.Target = normTarget

	var rotSalt [crypto.RotSaltSize]byte
	if err := crypto.RandomBytes(rotSalt[:]); err != nil {
		return err
	}
	if err := st.UpsertProfile(kr, lid, rotSalt, a.now().Unix(), boundRuleset, payload); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Created profile for %s.\n", label)
	return nil
}

func (a *App) cmdGetProfile(args []string) error {
	fs := pflag.NewFlagSet("get profile", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp get profile <profile> [label|username|email]",
		"Display stored metadata for a profile.",
		[]argDoc{
			{Name: "profile", Desc: "Profile name, domain, URL, IP address, or localhost."},
			{Name: "label|username|email", Desc: "Optional label, username, or email."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedTarget := len(pos) == 0

	var (
		rawTarget       string
		explicitAccount string
		normTarget      string
		st              *store.Store
		exists          bool
		kr              *store.Keyring
		row             *store.Row
		payload         crypto.EnvelopePayload
		found           bool
		err             error
	)

	step := 0
	if !promptedTarget {
		rawTarget = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normTarget, err = normalize.Target(rawTarget)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawTarget, explicitAccount, err = a.promptProfileTarget(nil, "Which profile would you like to inspect?", profileTargetExampleDesc)
			if err != nil {
				return err
			}
			normTarget, err = normalize.Target(rawTarget)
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
				return noticef("no profile info stored for %s", normalize.DisplayLabel(normTarget, explicitAccount))
			}
			a.setBackEnabled(a.backDepth > 0 || promptedTarget)
			masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedTarget {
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
			_, _, row, payload, _, found, err = a.resolveProfileSelection(st, kr, normTarget, explicitAccount, false)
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
		return noticef("no profile info stored for %s", normalize.DisplayLabel(normTarget, explicitAccount))
	}

	a.renderProfileInfo(effectiveProfileTarget(normTarget, payload), row, payload)
	return nil
}

func (a *App) cmdUpdateProfile(args []string) error {
	fs := pflag.NewFlagSet("update profile", pflag.ContinueOnError)

	var (
		labelFlag          string
		clearLabel         bool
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
	fs.StringVar(&labelFlag, "label", "", "set optional profile label")
	fs.StringVar(&labelFlag, "name", "", "set optional profile label")
	_ = fs.MarkHidden("name")
	fs.BoolVar(&clearLabel, "clear-label", false, "clear stored profile label")
	fs.BoolVar(&clearLabel, "clear-name", false, "clear stored profile label")
	_ = fs.MarkHidden("clear-name")
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "set rotation interval")
	fs.StringVarP(&usernameFlag, "username", "u", "", "set profile username")
	fs.BoolVar(&clearUsername, "clear-username", false, "clear stored username")
	fs.StringVarP(&emailFlag, "email", "m", "", "set profile email address")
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
	fs.BoolVar(&savePassword, "save-password", false, "save an existing password for this profile")
	fs.BoolVar(&clearSavedPassword, "clear-saved-password", false, "delete saved password and revert to derived generation")
	a.configureFlagSet(
		fs,
		"vp update profile <profile> [label|username|email] [flags]",
		"Update fields on an existing profile.",
		[]argDoc{
			{Name: "profile", Desc: "Profile name, domain, URL, IP address, or localhost."},
			{Name: "label|username|email", Desc: "Optional label, username, or email."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedTarget := len(pos) == 0

	anyFlag := fs.Changed("label") || fs.Changed("name") || fs.Changed("clear-label") || fs.Changed("clear-name") ||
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
		rawTarget       string
		explicitAccount string
		normTarget      string
		effectiveTarget string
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
		editorState     ui.ProfilePromptInput
		editorInited    bool
		editorErr       string
		newCredSeed     string
		newLID          [crypto.LookupIDSize]byte
		label           string
	)

	step := 0
	if !promptedTarget {
		rawTarget = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normTarget, err = normalize.Target(rawTarget)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 5 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawTarget, explicitAccount, err = a.promptProfileTarget(nil, "Which profile would you like to update?", profileTargetExampleDesc)
			if err != nil {
				return err
			}
			normTarget, err = normalize.Target(rawTarget)
			if err != nil {
				return err
			}
			step = 1

		case 1:
			a.setBackEnabled(a.backDepth > 0 || promptedTarget)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedTarget {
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
			effectiveTarget = normTarget
			if exists {
				if explicitAccount == "" && len(st.FindProfiles(kr, normTarget)) > 1 {
					promptedAccount = true
				}
				a.setBackEnabled(true)
				oldCredSeed, oldPrimary, existingRow, oldPayload, dupIDs, found, err = a.resolveProfileSelection(st, kr, normTarget, explicitAccount, false)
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
					effectiveTarget = effectiveProfileTarget(normTarget, oldPayload)
					oldRowKey = normalize.RowKey(effectiveTarget, oldPayload.Name, oldPayload.Username, oldPayload.Email)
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
					editorState = ui.ProfilePromptInput{
						Label:         payload.Name,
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
				edited, err := a.Prompter.ProfileEditor(normalize.DisplayLabel(effectiveTarget, oldPrimary), editorState, sortedRulesetNames(st), editorErr, func() (string, error) {
					return a.createRulesetInteractive(st, storePath)
				})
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
				payload.Name = edited.Label
				payload.Expires = edited.Expires
				payload.Username = edited.Username
				payload.Email = edited.Email
				payload.SavedPassword = edited.SavedPassword
				payload.Note = edited.Note
				payload.RecoveryCodes = edited.RecoveryCodes
				payload.TOTP = edited.TOTP
			} else {
				if clearLabel {
					payload.Name = ""
				}
				if fs.Changed("label") || fs.Changed("name") {
					payload.Name = strings.TrimSpace(labelFlag)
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

			newCredSeed = normalize.CredentialSeed(payload.Username, payload.Email)
			rowKey := normalize.RowKey(effectiveTarget, payload.Name, payload.Username, payload.Email)
			newLID = kr.Primary.LookupID(rowKey)
			newPrimary := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
			label = normalize.DisplayLabel(effectiveTarget, newPrimary)

			// Prevent silently overwriting a different existing profile.
			if found && existingRow != nil && oldRowKey != rowKey {
				if st.HasRowForKey(kr, rowKey) {
					if interactiveEditor {
						editorErr = fmt.Sprintf("A profile for %s already exists.", label)
						continue
					}
					return fmt.Errorf("a profile for %s already exists", label)
				}
			}
			step = 4

		case 4:
			// Guard: if updating an existing derived profile changes ANYTHING that
			// can affect password generation (credentials or bound ruleset), warn first.
			credChanged := oldCredSeed != newCredSeed
			rulesetChanged := existingRow != nil && existingRow.Ruleset != boundRuleset
			if found && oldPayload.SavedPassword == "" && payload.SavedPassword == "" && (credChanged || rulesetChanged) {
				changedSummary := changedGenerationSummary(oldPayload, payload, existingRow.Ruleset, boundRuleset)
				currentPW, err := a.derivePasswordForRow(st, masterPW, effectiveTarget, oldCredSeed, "", existingRow, oldPayload, true)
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

	payload.SiteTag = kr.Primary.ProfileTag(effectiveTarget)
	payload.Target = effectiveTarget

	if err := st.ChaffDuplicates(kr, dupIDs); err != nil {
		return err
	}
	if found && existingRow != nil && existingRow.LookupID != newLID {
		if err := st.ReplaceProfileKey(kr, existingRow.LookupID, newLID, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
			return err
		}
	} else {
		if err := st.UpsertProfile(kr, newLID, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
			return err
		}
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated profile for %s.\n", label)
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
		return "profile settings"
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1]
	}
}

func (a *App) cmdDeleteProfile(args []string) error {
	fs := pflag.NewFlagSet("delete profile", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp delete profile <profile> [label|username|email]",
		"Delete one or more local profiles and overwrite their rows with chaff.",
		[]argDoc{
			{Name: "profile", Desc: "Profile name, domain, URL, IP address, or localhost."},
			{Name: "label|username|email", Desc: "Optional label, username, or email."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	pos := fs.Args()
	promptedTarget := len(pos) == 0

	var (
		rawTarget       string
		explicitAccount string
		normTarget      string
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
	if !promptedTarget {
		rawTarget = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		normTarget, err = normalize.Target(rawTarget)
		if err != nil {
			return err
		}
		step = 1
	}

	for step < 3 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			rawTarget, explicitAccount, err = a.promptProfileTarget(nil, "Which profile would you like to delete?", profileTargetExampleDesc)
			if err != nil {
				return err
			}
			normTarget, err = normalize.Target(rawTarget)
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
				return noticef("no profile info stored for %s", normalize.DisplayLabel(normTarget, explicitAccount))
			}
			a.setBackEnabled(a.backDepth > 0 || promptedTarget)
			masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedTarget {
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
				_, primary, row, p, dups, found, err := a.resolveProfileSelection(st, kr, normTarget, explicitAccount, false)
				if errors.Is(err, ui.ErrBack) {
					step = 1
					continue
				}
				if err != nil {
					return err
				}
				if !found {
					return noticef("no profile info stored for %s", normalize.DisplayLabel(normTarget, explicitAccount))
				}
				targets = append(targets, deleteTarget{
					lid:    row.LookupID,
					dupIDs: dups,
					label:  normalize.DisplayLabel(effectiveProfileTarget(normTarget, p), primary),
				})
				step = 3
				continue
			}

			matches := st.FindProfiles(kr, normTarget)
			if len(matches) == 0 {
				return noticef("no profile info stored for %s", normTarget)
			}
			if len(matches) == 1 {
				m := matches[0]
				primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				targets = append(targets, deleteTarget{
					lid:    m.Row.LookupID,
					dupIDs: m.DuplicateIDs,
					label:  normalize.DisplayLabel(effectiveProfileTarget(normTarget, m.Payload), primary),
				})
				step = 3
				continue
			}

			multiTarget := matchesSpanMultipleTargets(matches, normTarget)
			if !a.Prompter.IsInteractive() {
				names := make([]string, len(matches))
				for i, m := range matches {
					names[i] = formatMatchOption(m, normTarget, multiTarget)
				}
				return noticef("multiple profiles exist for %s (%s); specify a label, username, or email on the command line", normTarget, strings.Join(names, ", "))
			}

			options := make([]string, 0, len(matches))
			byOption := make(map[string]store.ProfileMatch, len(matches))
			for _, m := range matches {
				opt := formatMatchOption(m, normTarget, multiTarget)
				options = append(options, opt)
				byOption[opt] = m
			}

			a.setBackEnabled(true)
			selected, err := a.Prompter.MultiSelect(
				fmt.Sprintf("Multiple profiles exist for %s. Select which profiles to delete:", normTarget),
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
				return noticef("no profiles selected for deletion")
			}
			for _, opt := range selected {
				m := byOption[opt]
				primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
				targets = append(targets, deleteTarget{
					lid:    m.Row.LookupID,
					dupIDs: m.DuplicateIDs,
					label:  normalize.DisplayLabel(effectiveProfileTarget(normTarget, m.Payload), primary),
				})
			}
			step = 3
		}
	}

	deletedCount := 0
	for _, tgt := range targets {
		deleted, err := st.DeleteProfile(kr, tgt.lid)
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
		return noticef("no profile info stored for %s", normTarget)
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	if deletedCount == 1 {
		fmt.Fprintf(a.Stdout, "Deleted profile for %s.\n", targets[0].label)
	} else {
		fmt.Fprintf(a.Stdout, "Deleted %d profiles for %s.\n", deletedCount, normTarget)
	}
	return nil
}

func (a *App) cmdListProfiles(args []string) error {
	fs := pflag.NewFlagSet("list profiles", pflag.ContinueOnError)
	var printOut bool
	fs.BoolVarP(&printOut, "print", "p", false, "print selected profile password to stdout")
	a.configureFlagSet(
		fs,
		"vp list profiles [-p]",
		"Decrypt and list stored profiles. In interactive mode, start typing to filter and press Enter to copy a profile's password.",
		nil,
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no profiles stored")
	}

	var (
		masterPW string
		profiles []store.ProfileMatch
		chosen   store.ProfileMatch
	)

	step := 0
	for step < 2 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if err != nil {
				return err
			}
			kr, err := st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}
			profiles = st.ListProfiles(kr)
			if len(profiles) == 0 {
				return noticef("no profiles found")
			}
			if !a.Prompter.IsInteractive() {
				for _, m := range profiles {
					fmt.Fprintln(a.Stdout, formatProfileListItem(m))
				}
				return nil
			}
			step = 1

		case 1:
			options := make([]string, 0, len(profiles))
			byOption := make(map[string]store.ProfileMatch, len(profiles))
			for _, m := range profiles {
				opt := formatProfileListItem(m)
				options = append(options, opt)
				byOption[opt] = m
			}
			a.setBackEnabled(true)
			choice, err := a.Prompter.Select("Select a profile:", options)
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return err
			}
			chosen = byOption[choice]
			step = 2
		}
	}

	row := chosen.Row
	payload := chosen.Payload
	target := payload.Target
	credSeed := normalize.CredentialSeed(payload.Username, payload.Email)
	primaryID := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
	relayLabel := normalize.RelayLabel(target, true, payload.Name, payload.Username, payload.Email, "")

	a.warnIfExpired(target, primaryID, relayLabel, &row, payload)

	var password string
	if payload.SavedPassword != "" {
		password = payload.SavedPassword
	} else {
		password, err = a.derivePasswordForRow(st, masterPW, target, credSeed, "", &row, payload, true)
		if err != nil {
			return err
		}
	}

	return a.deliverSecret("Password", relayLabel, password, "", printOut)
}

func formatProfileListItem(m store.ProfileMatch) string {
	relay := normalize.RelayLabel(m.Payload.Target, true, m.Payload.Name, m.Payload.Username, m.Payload.Email, "")
	return strings.TrimPrefix(relay, "profile ")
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
