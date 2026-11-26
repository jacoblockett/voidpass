package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/totp"
	"github.com/spf13/pflag"
)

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
		masterPW     string
	)
	fs.StringVarP(&rulesetName, "ruleset", "r", "", "bind named ruleset")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "rotation interval (e.g. 90d, 3mo)")
	fs.StringVarP(&usernameFlag, "username", "u", "", "site username")
	fs.StringVarP(&emailFlag, "email", "m", "", "site email address")
	fs.StringVarP(&noteFlag, "note", "n", "", "encrypted note (prefix @path to read from file)")
	fs.StringArrayVarP(&recoveryList, "recovery", "c", nil, "2FA recovery codes (comma-separated or repeatable)")
	fs.StringVarP(&totpFlag, "totp", "t", "", "TOTP secret or otpauth:// URI")
	fs.StringVar(&masterPW, "master", "", "master password (optional; positional arg preferred)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawAddr string
	if fs.NArg() >= 1 {
		rawAddr = fs.Arg(0)
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Site address")
		if err != nil {
			return err
		}
	}
	if masterPW == "" && fs.NArg() >= 2 {
		masterPW = fs.Arg(1)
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
		fs.Changed("email") || fs.Changed("note") || fs.Changed("recovery") || fs.Changed("totp")

	var payload crypto.EnvelopePayload
	if !anyFlag && a.Prompter.IsInteractive() {
		in, err := a.Prompter.SiteBuilder(sortedRulesetNames(st))
		if err != nil {
			return err
		}
		rulesetName = in.Ruleset
		expiresFlag = in.Expires
		usernameFlag = in.Username
		emailFlag = in.Email
		noteFlag = in.Note
		payload.RecoveryCodes = in.RecoveryCodes
		totpFlag = in.TOTP
	} else {
		payload.RecoveryCodes = parseRecoveryFlags(recoveryList)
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
	payload.Username = strings.TrimSpace(usernameFlag)
	payload.Email = strings.TrimSpace(emailFlag)
	if noteFlag != "" {
		noteText, err := resolveNoteInput(noteFlag)
		if err != nil {
			return err
		}
		payload.Note = noteText
	}
	if totpFlag != "" {
		if _, err := totp.Parse(totpFlag); err != nil {
			return err
		}
		payload.TOTP = strings.TrimSpace(totpFlag)
	}

	if masterPW == "" {
		masterPW, err = a.Prompter.MasterPassword("Master password")
		if err != nil {
			return err
		}
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	lid := keys.LookupID(normAddr)
	if _, _, exists := st.FindRow(lid); exists {
		return fmt.Errorf("site %q already exists (use `vp update site %s <master_password>`)", normAddr, normAddr)
	}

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
	fmt.Fprintf(a.Stdout, "Created site recipe for %s.\n", normAddr)
	return nil
}

func (a *App) cmdGetSite(args []string) error {
	fs := pflag.NewFlagSet("get site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var masterPW string
	fs.StringVar(&masterPW, "master", "", "master password (optional; positional arg preferred)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawAddr string
	if fs.NArg() >= 1 {
		rawAddr = fs.Arg(0)
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Site address")
		if err != nil {
			return err
		}
	}
	if masterPW == "" && fs.NArg() >= 2 {
		masterPW = fs.Arg(1)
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
		return fmt.Errorf("no local recipe stored for %s", normAddr)
	}

	if masterPW == "" {
		masterPW, err = a.Prompter.MasterPassword("Master password")
		if err != nil {
			return err
		}
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	lid := keys.LookupID(normAddr)
	row, payload, found, err := st.ReadSite(keys, lid)
	if err != nil {
		if errors.Is(err, crypto.ErrEnvelopeAuth) {
			return fmt.Errorf("failed to decrypt site data for %s (wrong master password or corrupted row)", normAddr)
		}
		return err
	}
	if !found {
		return fmt.Errorf("no local recipe stored for %s", normAddr)
	}

	a.renderSiteInfo(normAddr, row, payload)
	return nil
}

func (a *App) cmdUpdateSite(args []string) error {
	fs := pflag.NewFlagSet("update site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		rulesetName   string
		expiresFlag   string
		usernameFlag  string
		clearUsername bool
		emailFlag     string
		clearEmail    bool
		noteFlag      string
		appendNote    string
		clearNote     bool
		recoveryList  []string
		addRecovery   []string
		clearRecovery bool
		totpFlag      string
		clearTOTP     bool
		clearRuleset  bool
		clearExpires  bool
		masterPW      string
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
	fs.StringVar(&masterPW, "master", "", "master password (optional; positional arg preferred)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawAddr string
	if fs.NArg() >= 1 {
		rawAddr = fs.Arg(0)
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Site address to update")
		if err != nil {
			return err
		}
	}
	if masterPW == "" && fs.NArg() >= 2 {
		masterPW = fs.Arg(1)
	}
	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	st, storePath, exists, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	if masterPW == "" {
		masterPW, err = a.Prompter.MasterPassword("Master password")
		if err != nil {
			return err
		}
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	lid := keys.LookupID(normAddr)
	var (
		rotSalt      [crypto.RotSaltSize]byte
		rotatedAt    int64
		boundRuleset string
		payload      crypto.EnvelopePayload
	)

	if exists {
		row, existingPayload, found, err := st.ReadSite(keys, lid)
		if err != nil {
			if errors.Is(err, crypto.ErrEnvelopeAuth) {
				return fmt.Errorf("failed to decrypt site data for %s (wrong master password or corrupted row)", normAddr)
			}
			return err
		}
		if found {
			rotSalt = row.RotSalt
			rotatedAt = row.RotatedAt
			boundRuleset = row.Ruleset
			payload = existingPayload
		} else {
			if err := crypto.RandomBytes(rotSalt[:]); err != nil {
				return err
			}
			rotatedAt = a.now().Unix()
		}
	} else {
		if err := crypto.RandomBytes(rotSalt[:]); err != nil {
			return err
		}
		rotatedAt = a.now().Unix()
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

	if err := st.UpsertSite(keys, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated site recipe for %s.\n", normAddr)
	return nil
}

func (a *App) cmdDeleteSite(args []string) error {
	fs := pflag.NewFlagSet("delete site", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var masterPW string
	fs.StringVar(&masterPW, "master", "", "master password (optional; positional arg preferred)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawAddr string
	if fs.NArg() >= 1 {
		rawAddr = fs.Arg(0)
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Site address to delete")
		if err != nil {
			return err
		}
	}
	if masterPW == "" && fs.NArg() >= 2 {
		masterPW = fs.Arg(1)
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
		return fmt.Errorf("no local recipe stored for %s", normAddr)
	}

	if masterPW == "" {
		masterPW, err = a.Prompter.MasterPassword("Master password")
		if err != nil {
			return err
		}
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	lid := keys.LookupID(normAddr)
	deleted, err := st.DeleteSite(keys, lid)
	if err != nil {
		return err
	}
	if !deleted {
		return fmt.Errorf("no local recipe stored for %s", normAddr)
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Deleted local recipe for %s (reverted to stateless derivation).\n", normAddr)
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
