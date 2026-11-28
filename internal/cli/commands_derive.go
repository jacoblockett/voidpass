package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/totp"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

const unnamedStatelessChoice = "Don't use an account"

// resolveSiteSelection resolves a site row using either an explicit identifier
// (name, username, or email) or site-first encrypted SiteTag discovery.
// Returns (credSeed, primaryID, row, payload, dupIDs, found, err).
func (a *App) resolveSiteSelection(st *store.Store, kr *store.Keyring, normAddr, explicitAccount string, allowUnnamedFallback bool) (string, string, *store.Row, crypto.EnvelopePayload, [][crypto.LookupIDSize]byte, bool, error) {
	if st == nil || kr == nil {
		return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, false, nil
	}

	if explicitAccount != "" {
		// Scan all site profiles under normAddr via encrypted SiteTag so we catch
		// matches by Name, Username, or Email (and handle duplicates like admin vs admin+email).
		allMatches := st.FindSitesByAddress(kr, normAddr)
		var filtered []store.SiteMatch
		for _, m := range allMatches {
			if m.Payload.Name == explicitAccount || m.Payload.Username == explicitAccount || m.Payload.Email == explicitAccount {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) == 1 {
			m := filtered[0]
			r := m.Row
			return normalize.CredentialSeed(m.Payload.Username, m.Payload.Email),
				normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email),
				&r, m.Payload, m.DuplicateIDs, true, nil
		}
		if len(filtered) > 1 {
			return a.pickFromMatches(normAddr, filtered, false)
		}

		// Legacy O(1) lookup fallback for rows written before SiteTag existed.
		key := normalize.Key(normAddr, explicitAccount)
		row, payload, found, err := st.ReadSiteByKey(kr, key)
		if err != nil {
			if errors.Is(err, crypto.ErrEnvelopeAuth) {
				return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, true, fmt.Errorf("failed to decrypt site data for %s (wrong master password or corrupted row)", normalize.DisplayLabel(normAddr, explicitAccount))
			}
			return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, true, err
		}
		if found {
			seed := normalize.CredentialSeed(payload.Username, payload.Email)
			if seed == "" {
				seed = explicitAccount
			}
			primary := normalize.PrimaryIdentifier(payload.Name, payload.Username, payload.Email)
			if primary == "" {
				primary = explicitAccount
			}
			return seed, primary, row, payload, nil, true, nil
		}
		return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, false, nil
	}

	matches := st.FindSitesByAddress(kr, normAddr)
	if len(matches) == 0 {
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, nil
	}

	if len(matches) == 1 {
		m := matches[0]
		seed := normalize.CredentialSeed(m.Payload.Username, m.Payload.Email)
		primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		if (seed == "" && primary == "") || !allowUnnamedFallback || !a.Prompter.IsInteractive() {
			row := m.Row
			return seed, primary, &row, m.Payload, m.DuplicateIDs, true, nil
		}
		acctLabel := normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		choice, err := a.Prompter.Select(
			fmt.Sprintf("Found account %q for %s. Which account would you like to use?", acctLabel, normAddr),
			[]string{acctLabel, unnamedStatelessChoice},
		)
		if err != nil {
			return "", "", nil, crypto.EnvelopePayload{}, nil, false, err
		}
		if choice == unnamedStatelessChoice {
			return "", "", nil, crypto.EnvelopePayload{}, nil, false, nil
		}
		row := m.Row
		return seed, primary, &row, m.Payload, m.DuplicateIDs, true, nil
	}

	return a.pickFromMatches(normAddr, matches, allowUnnamedFallback)
}

func (a *App) pickFromMatches(normAddr string, matches []store.SiteMatch, allowUnnamedFallback bool) (string, string, *store.Row, crypto.EnvelopePayload, [][crypto.LookupIDSize]byte, bool, error) {
	if !a.Prompter.IsInteractive() {
		names := make([]string, len(matches))
		for i, m := range matches {
			names[i] = normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		}
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, noticef("multiple accounts exist for %s (%s); specify a username or email on the command line", normAddr, strings.Join(names, ", "))
	}

	options := make([]string, 0, len(matches)+1)
	byOption := make(map[string]store.SiteMatch, len(matches))
	for _, m := range matches {
		opt := normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		options = append(options, opt)
		byOption[opt] = m
	}
	if allowUnnamedFallback {
		options = append(options, unnamedStatelessChoice)
	}

	choice, err := a.Prompter.Select(
		fmt.Sprintf("Multiple accounts exist for %s. Which account would you like to use?", normAddr),
		options,
	)
	if err != nil {
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, err
	}
	if choice == unnamedStatelessChoice {
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, nil
	}
	chosen := byOption[choice]
	row := chosen.Row
	return normalize.CredentialSeed(chosen.Payload.Username, chosen.Payload.Email),
		normalize.PrimaryIdentifier(chosen.Payload.Name, chosen.Payload.Username, chosen.Payload.Email),
		&row, chosen.Payload, chosen.DuplicateIDs, true, nil
}

func (a *App) derivePasswordForRow(st *store.Store, masterPW, normAddr, credSeed, rulesetOverride string, row *store.Row, payload crypto.EnvelopePayload, siteExists bool) (string, error) {
	activeRule := ruleset.DefaultRuleset()
	activeRuleName := ""
	if rulesetOverride != "" {
		activeRuleName = rulesetOverride
	} else if siteExists && row != nil && row.Ruleset != "" {
		activeRuleName = row.Ruleset
	}
	if activeRuleName != "" {
		if st == nil {
			return "", fmt.Errorf("ruleset %q not found", activeRuleName)
		}
		r, ok := st.Rulesets[activeRuleName]
		if !ok {
			return "", fmt.Errorf("ruleset %q not found", activeRuleName)
		}
		activeRule = r
	}

	var rotSaltSlice []byte
	if siteExists && row != nil && payload.Rotated {
		rotSaltSlice = row.RotSalt[:]
	}

	key := normalize.Key(normAddr, credSeed)
	seed, err := crypto.DerivePasswordSeed(masterPW, key, rotSaltSlice, activeRule.CanonicalString())
	if err != nil {
		return "", err
	}
	return ruleset.GenerateDeterministic(activeRule, seed, nil)
}

func (a *App) cmdDerive(args []string) error {
	fs := pflag.NewFlagSet("vp", pflag.ContinueOnError)

	var (
		rulesetOverride string
		rotate          bool
		rotAlias        bool
		expiresFlag     string
		getUsername     bool
		getEmail        bool
		getNote         bool
		getRecovery     bool
		getTOTP         bool
		showInfo        bool
		printOut        bool
	)
	fs.StringVarP(&rulesetOverride, "ruleset", "r", "", "override ruleset name")
	fs.BoolVar(&rotate, "rotate", false, "rotate password salt")
	fs.BoolVar(&rotAlias, "rot", false, "alias for --rotate")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "set password expiration interval")
	fs.BoolVarP(&getUsername, "username", "u", false, "retrieve stored username")
	fs.BoolVarP(&getEmail, "email", "m", false, "retrieve stored email")
	fs.BoolVarP(&getNote, "note", "n", false, "retrieve stored note")
	fs.BoolVarP(&getRecovery, "recovery", "c", false, "retrieve stored 2FA recovery codes")
	fs.BoolVarP(&getTOTP, "totp", "t", false, "generate live TOTP code instead of password")
	fs.BoolVarP(&showInfo, "info", "i", false, "show stored site metadata")
	fs.BoolVarP(&printOut, "print", "p", false, "print output to stdout")
	a.configureFlagSet(
		fs,
		"vp <address> [profile|username|email] [flags]",
		"Derive a site password, generate a live TOTP code, or retrieve stored site fields.",
		[]argDoc{
			{Name: "address", Desc: "Site domain, URL, IP address, or localhost."},
			{Name: "profile|username|email", Desc: "Optional profile name, username, or email (username or email for stateless mode)."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}
	rotate = rotate || rotAlias

	pos := fs.Args()
	promptedAddr := len(pos) == 0

	var parsedExpires string
	if expiresFlag != "" {
		sp, err := duration.Parse(expiresFlag)
		if err != nil {
			return err
		}
		parsedExpires = sp.String()
	}

	needsStateWrite := rotate || parsedExpires != ""
	pullCount := 0
	for _, flagSet := range []bool{getUsername, getEmail, getNote, getRecovery, getTOTP} {
		if flagSet {
			pullCount++
		}
	}

	var (
		rawAddr         string
		explicitAccount string
		normAddr        string
		masterPW        string
		st              *store.Store
		storePath       string
		storeExists     bool
		kr              *store.Keyring
		credSeed        string
		primaryID       string
		siteRow         *store.Row
		payload         crypto.EnvelopePayload
		dupIDs          [][crypto.LookupIDSize]byte
		siteExists      bool
	)

	step := 0
	if !promptedAddr {
		rawAddr = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		var err error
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
			var err error
			rawAddr, err = a.Prompter.Address("Which site would you like to access?")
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
			var err error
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

			if needsStateWrite {
				st, storePath, storeExists, err = a.loadOrInitStore()
			} else {
				st, storePath, storeExists, err = a.loadStoreIfExists()
			}
			if err != nil {
				return err
			}
			kr = nil
			if st != nil {
				kr, err = st.DeriveKeyring(masterPW)
				if err != nil {
					return err
				}
			}
			step = 2

		case 2:
			credSeed = explicitAccount
			primaryID = explicitAccount
			siteRow = nil
			payload = crypto.EnvelopePayload{}
			dupIDs = nil
			siteExists = false
			if st != nil && storeExists {
				a.setBackEnabled(true)
				allowDefault := !showInfo && pullCount == 0
				var err error
				credSeed, primaryID, siteRow, payload, dupIDs, siteExists, err = a.resolveSiteSelection(st, kr, normAddr, explicitAccount, allowDefault)
				if errors.Is(err, ui.ErrBack) {
					step = 1
					continue
				}
				if err != nil {
					return err
				}
			}
			step = 3
		}
	}

	label := normalize.DisplayLabel(normAddr, primaryID)
	relayLabel := normalize.RelayLabel(normAddr, siteExists, payload.Name, payload.Username, payload.Email, explicitAccount)

	// Covertly create or update state on --rotate or --expires.
	if needsStateWrite {
		nowUnix := a.now().Unix()

		var rotSalt [crypto.RotSaltSize]byte
		var rotatedAt int64
		boundRuleset := ""
		var oldLID [crypto.LookupIDSize]byte
		if siteExists {
			oldLID = siteRow.LookupID
			rotSalt = siteRow.RotSalt
			rotatedAt = siteRow.RotatedAt
			boundRuleset = siteRow.Ruleset
		} else {
			if err := crypto.RandomBytes(rotSalt[:]); err != nil {
				return err
			}
			rotatedAt = nowUnix
			if explicitAccount != "" {
				if strings.Contains(explicitAccount, "@") {
					payload.Email = explicitAccount
				} else {
					payload.Username = explicitAccount
				}
			}
		}

		rowKey := normalize.RowKey(normAddr, payload.Name, payload.Username, payload.Email)
		lid := kr.Primary.LookupID(rowKey)
		payload.SiteTag = kr.Primary.SiteTag(normAddr)

		if rotate {
			if err := crypto.RandomBytes(rotSalt[:]); err != nil {
				return err
			}
			rotatedAt = nowUnix
			payload.Rotated = true
			payload.SavedPassword = ""
		}
		if parsedExpires != "" {
			payload.Expires = parsedExpires
		}
		if err := st.ChaffDuplicates(kr, dupIDs); err != nil {
			return err
		}
		if siteExists && oldLID != lid {
			if err := st.ReplaceSiteKey(kr, oldLID, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
				return err
			}
		} else {
			if err := st.UpsertSite(kr, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
				return err
			}
		}
		if err := st.Save(storePath); err != nil {
			return err
		}
		siteRow = &store.Row{
			LookupID:  lid,
			RotSalt:   rotSalt,
			RotatedAt: rotatedAt,
			Ruleset:   boundRuleset,
		}
		siteExists = true
		relayLabel = normalize.RelayLabel(normAddr, true, payload.Name, payload.Username, payload.Email, explicitAccount)
	}

	if showInfo {
		if !siteExists {
			return noticef("no site info stored for %s", label)
		}
		a.renderSiteInfo(normAddr, siteRow, payload)
		return nil
	}

	if pullCount > 0 {
		if !siteExists {
			return noticef("no site profile stored for %s", label)
		}
		return a.handleFieldPull(relayLabel, payload, getUsername, getEmail, getNote, getRecovery, getTOTP, printOut)
	}

	if rotate {
		fmt.Fprintf(a.Stderr, "Password for %s has been rotated.\n", relayLabel)
	}

	// Non-blocking expiration check.
	if siteExists && payload.Expires != "" {
		if sp, err := duration.Parse(payload.Expires); err == nil {
			rotatedAt := time.Unix(siteRow.RotatedAt, 0)
			expiresAt := sp.Add(rotatedAt)
			now := a.now()
			if now.After(expiresAt) {
				overdue := duration.FormatAge(now.Sub(expiresAt))
				rotateHint := normAddr
				if primaryID != "" {
					rotateHint = normAddr + " " + primaryID
				}
				printWarning(a.Stderr, fmt.Sprintf("password for %s expired %s ago. Rotate with: vp %s --rotate", relayLabel, overdue, rotateHint))
			}
		}
	}

	var password string
	if siteExists && payload.SavedPassword != "" {
		password = payload.SavedPassword
	} else {
		var err error
		password, err = a.derivePasswordForRow(st, masterPW, normAddr, credSeed, rulesetOverride, siteRow, payload, siteExists)
		if err != nil {
			return err
		}
	}

	return a.deliverSecret("Password", relayLabel, password, "", printOut)
}

func (a *App) handleFieldPull(label string, payload crypto.EnvelopePayload, getU, getM, getN, getC, getT, printOut bool) error {
	type pulled struct {
		name   string
		val    string
		suffix string
	}
	var items []pulled

	if getU {
		if payload.Username == "" {
			return noticef("no username stored for %s", label)
		}
		items = append(items, pulled{name: "Username", val: payload.Username})
	}
	if getM {
		if payload.Email == "" {
			return noticef("no email stored for %s", label)
		}
		items = append(items, pulled{name: "Email", val: payload.Email})
	}
	if getN {
		if payload.Note == "" {
			return noticef("no note stored for %s", label)
		}
		items = append(items, pulled{name: "Note", val: payload.Note})
	}
	if getC {
		if len(payload.RecoveryCodes) == 0 {
			return noticef("no recovery codes stored for %s", label)
		}
		items = append(items, pulled{name: "Recovery codes", val: strings.Join(payload.RecoveryCodes, "\n")})
	}
	if getT {
		if payload.TOTP == "" {
			return noticef("no TOTP secret stored for %s", label)
		}
		code, rem, err := totp.CodeAt(payload.TOTP, a.now())
		if err != nil {
			return fmt.Errorf("generate TOTP for %s: %w", label, err)
		}
		items = append(items, pulled{name: "TOTP", val: code, suffix: fmt.Sprintf("valid %ds", rem)})
	}

	if len(items) == 1 {
		it := items[0]
		return a.deliverSecret(it.name, label, it.val, it.suffix, printOut)
	}

	for _, it := range items {
		if it.suffix != "" {
			fmt.Fprintf(a.Stdout, "%s: %s (%s)\n", it.name, it.val, it.suffix)
		} else if strings.Contains(it.val, "\n") {
			fmt.Fprintf(a.Stdout, "%s:\n%s\n", it.name, it.val)
		} else {
			fmt.Fprintf(a.Stdout, "%s: %s\n", it.name, it.val)
		}
	}
	return nil
}

func (a *App) deliverSecret(kind, label, value, suffix string, printOut bool) error {
	if printOut {
		fmt.Fprintln(a.Stdout, value)
	}
	if a.CopyToClipboard != nil {
		if err := a.CopyToClipboard(value); err != nil {
			if !printOut {
				return fmt.Errorf("copy %s to clipboard failed (%v); rerun with --print to output to stdout", strings.ToLower(kind), err)
			}
		} else if !printOut {
			if suffix != "" {
				fmt.Fprintf(a.Stderr, "%s for %s copied to clipboard (%s).\n", kind, label, suffix)
			} else {
				fmt.Fprintf(a.Stderr, "%s for %s copied to clipboard.\n", kind, label)
			}
			return nil
		}
	}
	if suffix != "" {
		fmt.Fprintf(a.Stderr, "%s for %s (%s).\n", kind, label, suffix)
	}
	return nil
}

func (a *App) renderSiteInfo(normAddr string, row *store.Row, payload crypto.EnvelopePayload) {
	rows := []kvRow{
		{Label: "Site", Lines: []string{normAddr}},
	}
	if payload.Name != "" {
		rows = append(rows, kvRow{Label: "Name", Lines: []string{payload.Name}})
	}
	if payload.Username != "" {
		rows = append(rows, kvRow{Label: "Username", Lines: []string{payload.Username}})
	}
	if payload.Email != "" {
		rows = append(rows, kvRow{Label: "Email", Lines: []string{payload.Email}})
	}
	if row.Ruleset != "" {
		rows = append(rows, kvRow{Label: "Ruleset", Lines: []string{row.Ruleset}})
	}
	if payload.SavedPassword != "" {
		rows = append(rows, kvRow{Label: "Password", Lines: []string{"saved"}})
	}
	rotatedAt := time.Unix(row.RotatedAt, 0).UTC()
	if payload.Rotated {
		rows = append(rows, kvRow{Label: "Last rotated", Lines: []string{rotatedAt.Format(time.RFC3339)}})
	}
	if payload.Expires != "" {
		if sp, err := duration.Parse(payload.Expires); err == nil {
			expAt := sp.Add(rotatedAt)
			now := a.now().UTC()
			if now.After(expAt) {
				rows = append(rows, kvRow{
					Label: "Expires",
					Lines: []string{fmt.Sprintf("every %s (expired %s ago)", sp.LongString(), duration.FormatAge(now.Sub(expAt)))},
				})
			} else {
				rows = append(rows, kvRow{
					Label: "Expires",
					Lines: []string{fmt.Sprintf("every %s (in %s)", sp.LongString(), duration.FormatAge(expAt.Sub(now)))},
				})
			}
		}
	}
	if payload.Note != "" {
		noteLines := strings.Split(strings.ReplaceAll(payload.Note, "\r\n", "\n"), "\n")
		rows = append(rows, kvRow{Label: "Note", Lines: noteLines})
	}
	if len(payload.RecoveryCodes) > 0 {
		rows = append(rows, kvRow{Label: "Recovery codes", Lines: payload.RecoveryCodes})
	}
	if payload.TOTP != "" {
		rows = append(rows, kvRow{Label: "TOTP", Lines: []string{"configured"}})
	}
	writeAlignedKV(a.Stdout, rows)
}
