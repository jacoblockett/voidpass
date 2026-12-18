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

const unnamedStatelessChoice = "Don't use a stored profile"

func effectiveProfileTarget(fallback string, payload crypto.EnvelopePayload) string {
	if payload.Target != "" {
		return payload.Target
	}
	return fallback
}

func formatMatchOption(m store.ProfileMatch, fallbackTarget string, multiTarget bool) string {
	label := normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
	tgt := effectiveProfileTarget(fallbackTarget, m.Payload)
	if label == "" {
		return tgt
	}
	if multiTarget && tgt != "" && normalize.CanonicalName(label) != tgt {
		return tgt + " - " + label
	}
	return label
}

func matchesSpanMultipleTargets(matches []store.ProfileMatch, fallbackTarget string) bool {
	if len(matches) < 2 {
		return false
	}
	first := effectiveProfileTarget(fallbackTarget, matches[0].Payload)
	for _, m := range matches[1:] {
		if effectiveProfileTarget(fallbackTarget, m.Payload) != first {
			return true
		}
	}
	return false
}

// resolveProfileSelection resolves a profile row using either an explicit
// identifier (name, username, or email) or encrypted tag/name discovery.
// Returns (credSeed, primaryID, row, payload, dupIDs, found, err).
func (a *App) resolveProfileSelection(st *store.Store, kr *store.Keyring, normTarget, explicitAccount string, allowUnnamedFallback bool) (string, string, *store.Row, crypto.EnvelopePayload, [][crypto.LookupIDSize]byte, bool, error) {
	if st == nil || kr == nil {
		return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, false, nil
	}

	if explicitAccount != "" {
		allMatches := st.FindProfiles(kr, normTarget)
		var filtered []store.ProfileMatch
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
			return a.pickFromMatches(normTarget, filtered, false)
		}

		// Legacy O(1) lookup fallback for rows written before ProfileTag existed.
		key := normalize.Key(normTarget, explicitAccount)
		row, payload, found, err := st.ReadProfileByKey(kr, key)
		if err != nil {
			if errors.Is(err, crypto.ErrEnvelopeAuth) {
				return explicitAccount, explicitAccount, nil, crypto.EnvelopePayload{}, nil, true, fmt.Errorf("failed to decrypt profile data for %s (wrong master password or corrupted row)", normalize.DisplayLabel(normTarget, explicitAccount))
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

	matches := st.FindProfiles(kr, normTarget)
	if len(matches) == 0 {
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, nil
	}

	if len(matches) == 1 {
		m := matches[0]
		seed := normalize.CredentialSeed(m.Payload.Username, m.Payload.Email)
		primary := normalize.PrimaryIdentifier(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		matchedByName := m.Payload.Name != "" && normalize.CanonicalName(m.Payload.Name) == normTarget
		if (seed == "" && primary == "") || matchedByName || !allowUnnamedFallback || !a.Prompter.IsInteractive() {
			row := m.Row
			return seed, primary, &row, m.Payload, m.DuplicateIDs, true, nil
		}
		acctLabel := normalize.ProfileLabel(m.Payload.Name, m.Payload.Username, m.Payload.Email)
		choice, err := a.Prompter.Select(
			fmt.Sprintf("Found profile %q for %s. Which profile would you like to use?", acctLabel, normTarget),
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

	return a.pickFromMatches(normTarget, matches, allowUnnamedFallback)
}

func (a *App) pickFromMatches(normTarget string, matches []store.ProfileMatch, allowUnnamedFallback bool) (string, string, *store.Row, crypto.EnvelopePayload, [][crypto.LookupIDSize]byte, bool, error) {
	multiTarget := matchesSpanMultipleTargets(matches, normTarget)
	if !a.Prompter.IsInteractive() {
		names := make([]string, len(matches))
		for i, m := range matches {
			names[i] = formatMatchOption(m, normTarget, multiTarget)
		}
		return "", "", nil, crypto.EnvelopePayload{}, nil, false, noticef("multiple profiles exist for %s (%s); specify a label, username, or email on the command line", normTarget, strings.Join(names, ", "))
	}

	options := make([]string, 0, len(matches)+1)
	byOption := make(map[string]store.ProfileMatch, len(matches))
	for _, m := range matches {
		opt := formatMatchOption(m, normTarget, multiTarget)
		options = append(options, opt)
		byOption[opt] = m
	}
	if allowUnnamedFallback {
		options = append(options, unnamedStatelessChoice)
	}

	choice, err := a.Prompter.Select(
		fmt.Sprintf("Multiple profiles exist for %s. Which profile would you like to use?", normTarget),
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

func (a *App) derivePasswordForRow(st *store.Store, masterPW, normTarget, credSeed, rulesetOverride string, row *store.Row, payload crypto.EnvelopePayload, profileExists bool) (string, error) {
	statelessRoot := crypto.DeriveStatelessMasterKey(masterPW)
	return a.derivePasswordForRowFromRoot(st, statelessRoot, normTarget, credSeed, rulesetOverride, row, payload, profileExists)
}

func (a *App) derivePasswordForRowFromRoot(st *store.Store, statelessRoot []byte, normTarget, credSeed, rulesetOverride string, row *store.Row, payload crypto.EnvelopePayload, profileExists bool) (string, error) {
	activeRule := ruleset.DefaultRuleset()
	activeRuleName := ""
	if rulesetOverride != "" {
		activeRuleName = rulesetOverride
	} else if profileExists && row != nil && row.Ruleset != "" {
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
	if profileExists && row != nil && payload.Rotated {
		rotSaltSlice = row.RotSalt[:]
	}

	key := normalize.Key(normTarget, credSeed)
	seed, err := crypto.DerivePasswordSeedFromRoot(statelessRoot, key, rotSaltSlice, activeRule.CanonicalString())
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
	fs.BoolVarP(&showInfo, "info", "i", false, "show stored profile metadata")
	fs.BoolVarP(&printOut, "print", "p", false, "print output to stdout")
	a.configureFlagSet(
		fs,
		"vp <profile> [label|username|email] [flags]",
		"Derive a password, generate a live TOTP code, or retrieve stored profile fields.",
		[]argDoc{
			{Name: "profile", Desc: "Profile name, domain, URL, IP address, or localhost."},
			{Name: "label|username|email", Desc: "Optional label, username, or email (username or email for stateless mode)."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}
	rotate = rotate || rotAlias

	pos := fs.Args()
	promptedTarget := len(pos) == 0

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
		rawTarget       string
		explicitAccount string
		normTarget      string
		masterPW        string
		st              *store.Store
		storePath       string
		storeExists     bool
		kr              *store.Keyring
		credSeed        string
		primaryID       string
		profileRow      *store.Row
		payload         crypto.EnvelopePayload
		dupIDs          [][crypto.LookupIDSize]byte
		profileExists   bool
	)

	step := 0
	if !promptedTarget {
		rawTarget = pos[0]
		if len(pos) >= 2 {
			explicitAccount = normalize.Account(pos[1])
		}
		var err error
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
			var err error
			rawTarget, err = a.Prompter.Target("Which profile would you like to access?", profileTargetExampleDesc)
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
			var err error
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
			profileRow = nil
			payload = crypto.EnvelopePayload{}
			dupIDs = nil
			profileExists = false
			if st != nil && storeExists {
				a.setBackEnabled(true)
				allowDefault := !showInfo && pullCount == 0
				var err error
				credSeed, primaryID, profileRow, payload, dupIDs, profileExists, err = a.resolveProfileSelection(st, kr, normTarget, explicitAccount, allowDefault)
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

	effectiveTarget := effectiveProfileTarget(normTarget, payload)
	label := normalize.DisplayLabel(effectiveTarget, primaryID)
	relayLabel := normalize.RelayLabel(effectiveTarget, profileExists, payload.Name, payload.Username, payload.Email, explicitAccount)

	// Covertly create or update state on --rotate or --expires.
	if needsStateWrite {
		nowUnix := a.now().Unix()

		var rotSalt [crypto.RotSaltSize]byte
		var rotatedAt int64
		boundRuleset := ""
		var oldLID [crypto.LookupIDSize]byte
		if profileExists {
			oldLID = profileRow.LookupID
			rotSalt = profileRow.RotSalt
			rotatedAt = profileRow.RotatedAt
			boundRuleset = profileRow.Ruleset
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

		rowKey := normalize.RowKey(effectiveTarget, payload.Name, payload.Username, payload.Email)
		lid := kr.Primary.LookupID(rowKey)
		payload.SiteTag = kr.Primary.ProfileTag(effectiveTarget)
		payload.Target = effectiveTarget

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
		if profileExists && oldLID != lid {
			if err := st.ReplaceProfileKey(kr, oldLID, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
				return err
			}
		} else {
			if err := st.UpsertProfile(kr, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
				return err
			}
		}
		if err := st.Save(storePath); err != nil {
			return err
		}
		profileRow = &store.Row{
			LookupID:  lid,
			RotSalt:   rotSalt,
			RotatedAt: rotatedAt,
			Ruleset:   boundRuleset,
		}
		profileExists = true
		relayLabel = normalize.RelayLabel(effectiveTarget, true, payload.Name, payload.Username, payload.Email, explicitAccount)
	}

	if showInfo {
		if !profileExists {
			return noticef("no profile info stored for %s", label)
		}
		a.renderProfileInfo(effectiveTarget, profileRow, payload)
		return nil
	}

	if pullCount > 0 {
		if !profileExists {
			return noticef("no profile stored for %s", label)
		}
		return a.handleFieldPull(relayLabel, payload, getUsername, getEmail, getNote, getRecovery, getTOTP, printOut)
	}

	if rotate {
		fmt.Fprintf(a.Stderr, "Password for %s has been rotated.\n", relayLabel)
	}

	// Non-blocking expiration check.
	if profileExists {
		a.warnIfExpired(effectiveTarget, primaryID, relayLabel, profileRow, payload)
	}

	var password string
	if profileExists && payload.SavedPassword != "" {
		password = payload.SavedPassword
	} else {
		var err error
		password, err = a.derivePasswordForRow(st, masterPW, effectiveTarget, credSeed, rulesetOverride, profileRow, payload, profileExists)
		if err != nil {
			return err
		}
	}

	return a.deliverSecret("Password", relayLabel, password, "", printOut)
}

func (a *App) warnIfExpired(effectiveTarget, primaryID, relayLabel string, row *store.Row, payload crypto.EnvelopePayload) {
	if row == nil || payload.Expires == "" {
		return
	}
	sp, err := duration.Parse(payload.Expires)
	if err != nil {
		return
	}
	rotatedAt := time.Unix(row.RotatedAt, 0)
	expiresAt := sp.Add(rotatedAt)
	now := a.now()
	if now.After(expiresAt) {
		overdue := duration.FormatAge(now.Sub(expiresAt))
		rotateHint := formatCLIArg(effectiveTarget)
		if primaryID != "" && normalize.CanonicalName(primaryID) != effectiveTarget {
			rotateHint = rotateHint + " " + formatCLIArg(primaryID)
		}
		printWarning(a.Stderr, fmt.Sprintf("password for %s expired %s ago. Rotate with: vp %s --rotate", relayLabel, overdue, rotateHint))
	}
}

func formatCLIArg(s string) string {
	if strings.Contains(s, " ") {
		return fmt.Sprintf("%q", s)
	}
	return s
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

func (a *App) renderProfileInfo(normTarget string, row *store.Row, payload crypto.EnvelopePayload) {
	rows := []kvRow{
		{Label: "Profile", Lines: []string{normTarget}},
	}
	if payload.Name != "" && normalize.CanonicalName(payload.Name) != normTarget {
		rows = append(rows, kvRow{Label: "Label", Lines: []string{payload.Name}})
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
