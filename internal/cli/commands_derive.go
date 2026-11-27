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
	"github.com/spf13/pflag"
)

const defaultProfileChoice = "Default (no profile)"

// resolveSiteSelection resolves a site row using either an explicit profile or
// site-first encrypted SiteTag discovery (prompting only when multiple profiles exist).
func (a *App) resolveSiteSelection(st *store.Store, keys *crypto.StoreKeys, normAddr, explicitProfile string, allowDefaultFallback bool) (string, *store.Row, crypto.EnvelopePayload, bool, error) {
	if st == nil || keys == nil {
		return explicitProfile, nil, crypto.EnvelopePayload{}, false, nil
	}

	if explicitProfile != "" {
		key := normalize.Key(normAddr, explicitProfile)
		lid := keys.LookupID(key)
		row, payload, found, err := st.ReadSite(keys, lid)
		if err != nil {
			if errors.Is(err, crypto.ErrEnvelopeAuth) {
				return explicitProfile, nil, crypto.EnvelopePayload{}, true, fmt.Errorf("failed to decrypt site data for %s (wrong master password or corrupted row)", normalize.DisplayLabel(normAddr, explicitProfile))
			}
			return explicitProfile, nil, crypto.EnvelopePayload{}, true, err
		}
		return explicitProfile, row, payload, found, nil
	}

	matches := st.FindSitesByAddress(keys, normAddr)
	if len(matches) == 0 {
		return "", nil, crypto.EnvelopePayload{}, false, nil
	}

	// Single match: if it's the default profile (or we don't need a stateless fallback), use it directly.
	if len(matches) == 1 {
		m := matches[0]
		if m.Payload.Profile == "" || !allowDefaultFallback || !a.Prompter.IsInteractive() {
			row := m.Row
			return m.Payload.Profile, &row, m.Payload, true, nil
		}
		// Only a named profile exists during password derivation in interactive mode:
		// let the user pick it or fall back to default stateless derivation.
		choice, err := a.Prompter.Select(
			fmt.Sprintf("Found profile %q for %s. Which profile would you like to use?", m.Payload.Profile, normAddr),
			[]string{m.Payload.Profile, defaultProfileChoice},
		)
		if err != nil {
			return "", nil, crypto.EnvelopePayload{}, false, err
		}
		if choice == defaultProfileChoice {
			return "", nil, crypto.EnvelopePayload{}, false, nil
		}
		row := m.Row
		return m.Payload.Profile, &row, m.Payload, true, nil
	}

	// Multiple profiles exist for this site: prompt the user to choose one.
	if !a.Prompter.IsInteractive() {
		names := make([]string, len(matches))
		for i, m := range matches {
			if m.Payload.Profile == "" {
				names[i] = "(default)"
			} else {
				names[i] = m.Payload.Profile
			}
		}
		return "", nil, crypto.EnvelopePayload{}, false, noticef("multiple profiles exist for %s (%s); specify one on the command line", normAddr, strings.Join(names, ", "))
	}

	options := make([]string, 0, len(matches))
	byOption := make(map[string]store.SiteMatch, len(matches))
	for _, m := range matches {
		opt := m.Payload.Profile
		if opt == "" {
			opt = defaultProfileChoice
		}
		options = append(options, opt)
		byOption[opt] = m
	}

	choice, err := a.Prompter.Select(
		fmt.Sprintf("Multiple profiles exist for %s. Which profile would you like to use?", normAddr),
		options,
	)
	if err != nil {
		return "", nil, crypto.EnvelopePayload{}, false, err
	}
	chosen := byOption[choice]
	row := chosen.Row
	return chosen.Payload.Profile, &row, chosen.Payload, true, nil
}

func (a *App) cmdDerive(args []string) error {
	fs := pflag.NewFlagSet("vp", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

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

	if err := fs.Parse(args); err != nil {
		return err
	}
	rotate = rotate || rotAlias

	pos := fs.Args()
	var rawAddr, explicitProfile string
	if len(pos) >= 1 {
		rawAddr = pos[0]
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Which site would you like to access?")
		if err != nil {
			return err
		}
	}
	if len(pos) >= 2 {
		explicitProfile = normalize.Profile(pos[1])
	}

	normAddr, err := normalize.Address(rawAddr)
	if err != nil {
		return err
	}

	var parsedExpires string
	if expiresFlag != "" {
		sp, err := duration.Parse(expiresFlag)
		if err != nil {
			return err
		}
		parsedExpires = sp.String()
	}

	masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
	if err != nil {
		return err
	}

	needsStateWrite := rotate || parsedExpires != ""
	var (
		st          *store.Store
		storePath   string
		storeExists bool
		keys        *crypto.StoreKeys
		profile     = explicitProfile
		siteRow     *store.Row
		payload     crypto.EnvelopePayload
		siteExists  bool
	)

	if needsStateWrite {
		st, storePath, storeExists, err = a.loadOrInitStore()
		if err != nil {
			return err
		}
	} else {
		st, storePath, storeExists, err = a.loadStoreIfExists()
		if err != nil {
			return err
		}
	}

	pullCount := 0
	for _, flagSet := range []bool{getUsername, getEmail, getNote, getRecovery, getTOTP} {
		if flagSet {
			pullCount++
		}
	}

	if st != nil {
		keys, err = crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
		if err != nil {
			return err
		}
		if storeExists {
			allowDefault := !showInfo && pullCount == 0
			profile, siteRow, payload, siteExists, err = a.resolveSiteSelection(st, keys, normAddr, explicitProfile, allowDefault)
			if err != nil {
				return err
			}
		}
	}

	key := normalize.Key(normAddr, profile)
	label := normalize.DisplayLabel(normAddr, profile)

	// Covertly create or update state on --rotate or --expires.
	if needsStateWrite {
		lid := keys.LookupID(key)
		nowUnix := a.now().Unix()

		var rotSalt [crypto.RotSaltSize]byte
		var rotatedAt int64
		boundRuleset := ""
		if siteExists {
			rotSalt = siteRow.RotSalt
			rotatedAt = siteRow.RotatedAt
			boundRuleset = siteRow.Ruleset
		} else {
			if err := crypto.RandomBytes(rotSalt[:]); err != nil {
				return err
			}
			rotatedAt = nowUnix
		}

		payload.SiteTag = keys.SiteTag(normAddr)
		payload.Profile = profile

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
		if err := st.UpsertSite(keys, lid, rotSalt, rotatedAt, boundRuleset, payload); err != nil {
			return err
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
	}

	if showInfo {
		if !siteExists {
			fmt.Fprintf(a.Stdout, "Site: %s\nState: stateless (no local recipe stored)\nRuleset: default\n", label)
			return nil
		}
		a.renderSiteInfo(normAddr, profile, siteRow, payload)
		return nil
	}

	if pullCount > 0 {
		if !siteExists {
			return noticef("no local recipe stored for %s", label)
		}
		return a.handleFieldPull(label, payload, getUsername, getEmail, getNote, getRecovery, getTOTP, printOut)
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
				if profile != "" {
					rotateHint = normAddr + " " + profile
				}
				printWarning(a.Stderr, fmt.Sprintf("password for %s expired %s ago. Rotate with: vp %s --rotate", label, overdue, rotateHint))
			}
		}
	}

	var password string
	if siteExists && payload.SavedPassword != "" {
		password = payload.SavedPassword
	} else {
		activeRule := ruleset.DefaultRuleset()
		activeRuleName := ""
		if rulesetOverride != "" {
			activeRuleName = rulesetOverride
		} else if siteExists && siteRow.Ruleset != "" {
			activeRuleName = siteRow.Ruleset
		}
		if activeRuleName != "" {
			if st == nil {
				return fmt.Errorf("ruleset %q not found (no local store initialized)", activeRuleName)
			}
			r, ok := st.Rulesets[activeRuleName]
			if !ok {
				return fmt.Errorf("ruleset %q not found", activeRuleName)
			}
			activeRule = r
		}

		var rotSaltSlice []byte
		if siteExists && payload.Rotated {
			rotSaltSlice = siteRow.RotSalt[:]
		}

		seed, err := crypto.DerivePasswordSeed(masterPW, key, rotSaltSlice, activeRule.CanonicalString())
		if err != nil {
			return err
		}
		password, err = ruleset.GenerateDeterministic(activeRule, seed, nil)
		if err != nil {
			return err
		}
	}

	return a.deliverSecret("Password", label, password, "", printOut)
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

func (a *App) renderSiteInfo(normAddr, profile string, row *store.Row, payload crypto.EnvelopePayload) {
	label := normalize.DisplayLabel(normAddr, profile)
	rsLabel := "default"
	if row.Ruleset != "" {
		rsLabel = row.Ruleset
	}
	fmt.Fprintf(a.Stdout, "Site: %s\n", label)
	fmt.Fprintf(a.Stdout, "Ruleset: %s\n", rsLabel)
	if payload.SavedPassword != "" {
		fmt.Fprintf(a.Stdout, "Password: saved on disk (rotate to switch to derived)\n")
	}
	rotatedAt := time.Unix(row.RotatedAt, 0).UTC()
	if payload.Rotated {
		fmt.Fprintf(a.Stdout, "Rotated: %s\n", rotatedAt.Format(time.RFC3339))
	} else {
		fmt.Fprintf(a.Stdout, "Rotated: never (stateless derivation)\n")
	}
	if payload.Expires != "" {
		if sp, err := duration.Parse(payload.Expires); err == nil {
			expAt := sp.Add(rotatedAt)
			now := a.now().UTC()
			if now.After(expAt) {
				fmt.Fprintf(a.Stdout, "Expires: every %s (EXPIRED %s ago)\n", payload.Expires, duration.FormatAge(now.Sub(expAt)))
			} else {
				fmt.Fprintf(a.Stdout, "Expires: every %s (in %s)\n", payload.Expires, duration.FormatAge(expAt.Sub(now)))
			}
		} else {
			fmt.Fprintf(a.Stdout, "Expires: %s\n", payload.Expires)
		}
	}
	if payload.Username != "" {
		fmt.Fprintf(a.Stdout, "Username: %s\n", payload.Username)
	}
	if payload.Email != "" {
		fmt.Fprintf(a.Stdout, "Email: %s\n", payload.Email)
	}
	if payload.Note != "" {
		fmt.Fprintf(a.Stdout, "Note:\n%s\n", payload.Note)
	}
	if len(payload.RecoveryCodes) > 0 {
		fmt.Fprintf(a.Stdout, "Recovery codes:\n")
		for _, c := range payload.RecoveryCodes {
			fmt.Fprintf(a.Stdout, "  - %s\n", c)
		}
	}
	if payload.TOTP != "" {
		fmt.Fprintf(a.Stdout, "TOTP: configured\n")
	}
}
