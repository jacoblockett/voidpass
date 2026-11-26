package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/totp"
	"github.com/spf13/pflag"
)

func (a *App) cmdDerive(args []string) error {
	fs := pflag.NewFlagSet("vp", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		rulesetOverride string
		rotate          bool
		rotAlias        bool
		expiresFlag     string
		showTOTP        bool
		showInfo        bool
		printOut        bool
	)
	fs.StringVarP(&rulesetOverride, "ruleset", "r", "", "override ruleset name")
	fs.BoolVar(&rotate, "rotate", false, "rotate password salt")
	fs.BoolVar(&rotAlias, "rot", false, "alias for --rotate")
	fs.StringVarP(&expiresFlag, "expires", "e", "", "set password expiration interval")
	fs.BoolVarP(&showTOTP, "totp", "t", false, "generate live TOTP code instead of password")
	fs.BoolVarP(&showInfo, "info", "i", false, "show stored site metadata")
	fs.BoolVarP(&printOut, "print", "p", false, "print derived password (or TOTP code) to stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	rotate = rotate || rotAlias

	pos := fs.Args()
	var rawAddr, masterPW string
	if len(pos) >= 1 {
		rawAddr = pos[0]
	} else {
		var err error
		rawAddr, err = a.Prompter.Address("Site address")
		if err != nil {
			return err
		}
	}
	if len(pos) >= 2 {
		masterPW = pos[1]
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

	if masterPW == "" {
		masterPW, err = a.Prompter.MasterPassword("Master password")
		if err != nil {
			return err
		}
	}

	needsStateWrite := rotate || parsedExpires != ""
	var (
		st          *store.Store
		storePath   string
		storeExists bool
		keys        *crypto.StoreKeys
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

	if st != nil {
		keys, err = crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
		if err != nil {
			return err
		}
		if storeExists {
			lid := keys.LookupID(normAddr)
			siteRow, payload, siteExists, err = st.ReadSite(keys, lid)
			if err != nil {
				if errors.Is(err, crypto.ErrEnvelopeAuth) {
					return fmt.Errorf("failed to decrypt site data for %s (wrong master password or corrupted row)", normAddr)
				}
				return err
			}
		}
	}

	// Covertly create or update state on --rotate or --expires.
	if needsStateWrite {
		lid := keys.LookupID(normAddr)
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

		if rotate {
			if err := crypto.RandomBytes(rotSalt[:]); err != nil {
				return err
			}
			rotatedAt = nowUnix
			payload.Rotated = true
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

	// Handle -t / --totp lookup (same interface as password derivation).
	if showTOTP {
		if !siteExists || payload.TOTP == "" {
			return fmt.Errorf("no TOTP secret stored for %s", normAddr)
		}
		code, rem, err := totp.CodeAt(payload.TOTP, a.now())
		if err != nil {
			return fmt.Errorf("generate TOTP for %s: %w", normAddr, err)
		}
		if printOut {
			fmt.Fprintln(a.Stdout, code)
		}
		if a.CopyToClipboard != nil {
			if err := a.CopyToClipboard(code); err != nil {
				if !printOut {
					return fmt.Errorf("copy TOTP to clipboard failed (%v); rerun with --print to output to stdout", err)
				}
			} else if !printOut {
				fmt.Fprintf(a.Stderr, "TOTP for %s copied to clipboard (valid %ds).\n", normAddr, rem)
				return nil
			}
		}
		fmt.Fprintf(a.Stderr, "TOTP for %s valid for %ds.\n", normAddr, rem)
		return nil
	}

	// Handle --info inspection.
	if showInfo {
		if !siteExists {
			fmt.Fprintf(a.Stdout, "Site: %s\nState: stateless (no local recipe stored)\nRuleset: default\n", normAddr)
			return nil
		}
		a.renderSiteInfo(normAddr, siteRow, payload)
		return nil
	}

	// Resolve active ruleset: CLI override > bound site ruleset > built-in default.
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

	// Non-blocking expiration check.
	if siteExists && payload.Expires != "" {
		if sp, err := duration.Parse(payload.Expires); err == nil {
			rotatedAt := time.Unix(siteRow.RotatedAt, 0)
			expiresAt := sp.Add(rotatedAt)
			now := a.now()
			if now.After(expiresAt) {
				overdue := duration.FormatAge(now.Sub(expiresAt))
				fmt.Fprintf(a.Stderr, "Warning: password for %s expired %s ago. Rotate with: vp %s --rotate\n", normAddr, overdue, normAddr)
			}
		}
	}

	// Derive password deterministically. Only mix rot_salt when the site has actually been rotated.
	var rotSaltSlice []byte
	if siteExists && payload.Rotated {
		rotSaltSlice = siteRow.RotSalt[:]
	}

	seed, err := crypto.DerivePasswordSeed(masterPW, normAddr, rotSaltSlice, activeRule.CanonicalString())
	if err != nil {
		return err
	}
	password, err := ruleset.GenerateDeterministic(activeRule, seed, nil)
	if err != nil {
		return err
	}

	if printOut {
		fmt.Fprintln(a.Stdout, password)
	}
	if a.CopyToClipboard != nil {
		if err := a.CopyToClipboard(password); err != nil {
			if !printOut {
				return fmt.Errorf("copy to clipboard failed (%v); rerun with --print to output to stdout", err)
			}
		} else if !printOut {
			fmt.Fprintf(a.Stderr, "Password for %s copied to clipboard.\n", normAddr)
		}
	}
	return nil
}

func (a *App) renderSiteInfo(normAddr string, row *store.Row, payload crypto.EnvelopePayload) {
	rsLabel := "default"
	if row.Ruleset != "" {
		rsLabel = row.Ruleset
	}
	fmt.Fprintf(a.Stdout, "Site: %s\n", normAddr)
	fmt.Fprintf(a.Stdout, "Ruleset: %s\n", rsLabel)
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
		fmt.Fprintf(a.Stdout, "TOTP: configured (query with: vp %s <master_password> -t)\n", normAddr)
	}
}
