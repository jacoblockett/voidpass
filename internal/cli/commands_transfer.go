package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/extimport"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

func (a *App) cmdExport(args []string) error {
	fs := pflag.NewFlagSet("export", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp export [directory]",
		"Export your local store to a portable binary file (vpstore).",
		[]argDoc{
			{Name: "directory", Desc: "Optional output directory or file path (defaults to current directory)."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("expected at most one output directory")
	}

	outPath := ""
	if fs.NArg() == 1 {
		outPath = fs.Arg(0)
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local store found to export")
	}

	targetPath, err := resolveOutputPath(outPath, "vpstore", storePath)
	if err != nil {
		return err
	}

	data, err := st.ExportFull(nil)
	if err != nil {
		return err
	}

	if err := writeFileAtomic(targetPath, data); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Exported store to %s.\n", targetPath)
	return nil
}

func (a *App) cmdImport(args []string) error {
	fs := pflag.NewFlagSet("import", pflag.ContinueOnError)

	var overwrite bool
	fs.BoolVar(&overwrite, "overwrite", false, "force incoming rows and rulesets to win conflicts")
	a.configureFlagSet(
		fs,
		"vp import <file> [--overwrite]",
		"Import a VoidPass backup or external password manager export into your local store.",
		[]argDoc{
			{Name: "file", Desc: "Path to a VoidPass store backup or supported external export file."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	var inFile string
	if fs.NArg() >= 1 {
		inFile = strings.TrimSpace(fs.Arg(0))
	} else {
		a.setBackEnabled(a.backDepth > 0)
		var err error
		inFile, err = a.Prompter.Input("Which export file would you like to import?", func(s string) error {
			t := strings.TrimSpace(s)
			if t == "" {
				return fmt.Errorf("enter an export file path")
			}
			expanded, err := expandHome(t)
			if err != nil {
				return err
			}
			info, err := os.Stat(expanded)
			if err != nil {
				return fmt.Errorf("file %q not found", t)
			}
			if info.IsDir() {
				return fmt.Errorf("%q is a directory, not an export file", t)
			}
			raw, err := os.ReadFile(expanded)
			if err != nil {
				return fmt.Errorf("cannot read %q: %v", t, err)
			}
			if _, err := store.Decode(raw); err == nil {
				return nil
			}
			if _, err := extimport.Parse(raw); err == nil {
				return nil
			} else {
				return err
			}
		})
		if err != nil {
			return err
		}
	}

	inFile, err := expandHome(inFile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(inFile)
	if err != nil {
		return fmt.Errorf("read import file: %w", err)
	}

	// Native VoidPass store backup (VPDB magic header).
	if incoming, err := store.Decode(raw); err == nil {
		return a.importNativeStore(incoming, overwrite)
	}

	// External password manager export.
	parsed, err := extimport.Parse(raw)
	if err != nil {
		return err
	}
	return a.importExternalExport(inFile, parsed, overwrite)
}

func (a *App) importNativeStore(incoming *store.Store, overwrite bool) error {
	st, storePath, existed, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	onConflict := func(name string, _, _ ruleset.Ruleset) (bool, error) {
		return a.Prompter.Confirm(
			fmt.Sprintf("Ruleset %q differs between your local store and the import. Overwrite local?", name),
			"Choose No to keep your local ruleset definition.",
		)
	}

	adoptHeader := !existed
	if adoptHeader && (incoming.Header.Flags&store.FlagRulesetsOnly) == 0 {
		st.Rows = nil
	}

	if _, err := st.Import(incoming, adoptHeader, overwrite, onConflict); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}

	fmt.Fprintln(a.Stdout, "Done.")
	return nil
}

func (a *App) importExternalExport(inFile string, parsed *extimport.ParseResult, overwrite bool) error {
	failed := append([]extimport.FailedEntry(nil), parsed.Failed...)
	if len(parsed.Entries) == 0 {
		if len(failed) > 0 {
			failedPath, err := extimport.WriteFailedCSV(filepath.Dir(inFile), failed)
			if err != nil {
				return fmt.Errorf("write failed import report: %w", err)
			}
			return noticef("no valid logins found to import. %d %s failed; see %s", len(failed), pluralize(len(failed), "item", "items"), failedPath)
		}
		return noticef("no logins found in %s", inFile)
	}

	printWarning(a.Stderr, "Storing fixed passwords runs counter to VoidPass's stateless model. This import exists solely as a convenience so you do not have to update every password immediately. Rotate your passwords as soon as possible with \"vp <site> --rotate\" so saved passwords are cleared from disk and replaced with derived passwords.")
	fmt.Fprintf(a.Stderr, "Detected %s export: %d %s ready to import.\n", parsed.Source, len(parsed.Entries), pluralize(len(parsed.Entries), "login", "logins"))
	retained := []string{"site address", "profile name", "username", "email", "saved password", "note", "TOTP"}
	if parsed.HasRulesets {
		retained = append(retained, "rulesets")
	}
	if parsed.HasExpires {
		retained = append(retained, "expiration intervals")
	}
	fmt.Fprintf(a.Stderr, "Retained fields: %s, and %s.\n", strings.Join(retained[:len(retained)-1], ", "), retained[len(retained)-1])

	var masterPW string
	step := 0
	for step < 2 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			ok, err := a.Prompter.Confirm("Proceed with importing these logins into your local store?", "")
			if err != nil {
				return err
			}
			if !ok {
				return noticef("import canceled")
			}
			step = 1

		case 1:
			a.setBackEnabled(true)
			var err error
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return err
			}
			step = 2
		}
	}

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}
	kr, err := st.DeriveKeyring(masterPW)
	if err != nil {
		return err
	}

	if st.Rulesets == nil {
		st.Rulesets = make(map[string]ruleset.Ruleset)
	}
	canonicalToName := make(map[string]string, len(st.Rulesets))
	existingRSNames := make([]string, 0, len(st.Rulesets))
	for name := range st.Rulesets {
		existingRSNames = append(existingRSNames, name)
	}
	sort.Strings(existingRSNames)
	for _, name := range existingRSNames {
		canon := st.Rulesets[name].CanonicalString()
		if _, exists := canonicalToName[canon]; !exists {
			canonicalToName[canon] = name
		}
	}

	nowUnix := a.now().Unix()
	imported := 0
	rulesetsCreated := 0
	batchSeen := make(map[string]bool, len(parsed.Entries))

	for _, e := range parsed.Entries {
		rowKey := normalize.RowKey(e.Address, e.Name, e.Username, e.Email)
		existsInStore := st.HasRowForKey(kr, rowKey)
		existsInBatch := batchSeen[rowKey]

		if (existsInStore || existsInBatch) && !overwrite {
			failed = append(failed, extimport.FailedEntry{
				URL:      e.Address,
				Username: e.Username,
				Email:    e.Email,
				Password: e.SavedPassword,
				Reason:   "Profile already exists",
			})
			continue
		}

		if existsInStore && overwrite {
			for _, m := range st.FindSitesByAddress(kr, e.Address) {
				if normalize.RowKey(e.Address, m.Payload.Name, m.Payload.Username, m.Payload.Email) == rowKey {
					if _, err := st.DeleteSite(kr, m.Row.LookupID); err != nil {
						return err
					}
					if err := st.ChaffDuplicates(kr, m.DuplicateIDs); err != nil {
						return err
					}
				}
			}
		}

		boundRuleset := ""
		if e.Ruleset != nil {
			canon := e.Ruleset.CanonicalString()
			if existingName, ok := canonicalToName[canon]; ok {
				boundRuleset = existingName
			} else {
				rsName := uniqueImportedRulesetName(st.Rulesets, parsed.Source, e.Address)
				st.Rulesets[rsName] = *e.Ruleset
				canonicalToName[canon] = rsName
				boundRuleset = rsName
				rulesetsCreated++
			}
		}

		var rotSalt [crypto.RotSaltSize]byte
		if err := crypto.RandomBytes(rotSalt[:]); err != nil {
			return err
		}

		lid := kr.Primary.LookupID(rowKey)
		payload := crypto.EnvelopePayload{
			SiteTag:       kr.Primary.SiteTag(e.Address),
			Expires:       e.Expires,
			Name:          e.Name,
			Username:      e.Username,
			Email:         e.Email,
			SavedPassword: e.SavedPassword,
			Note:          e.Note,
			TOTP:          e.TOTP,
		}
		if err := st.UpsertSiteDeferredChaff(kr, lid, rotSalt, nowUnix, boundRuleset, payload); err != nil {
			return err
		}
		batchSeen[rowKey] = true
		imported++
	}

	if imported > 0 {
		if err := st.MutateChaff(kr); err != nil {
			return err
		}
		if err := st.Save(storePath); err != nil {
			return err
		}
	}

	summary := fmt.Sprintf("Imported %d %s", imported, pluralize(imported, "site profile", "site profiles"))
	if rulesetsCreated > 0 {
		summary += fmt.Sprintf(" and %d %s", rulesetsCreated, pluralize(rulesetsCreated, "ruleset", "rulesets"))
	}
	if len(failed) > 0 {
		failedPath, err := extimport.WriteFailedCSV(filepath.Dir(inFile), failed)
		if err != nil {
			return fmt.Errorf("write failed import report: %w", err)
		}
		fmt.Fprintf(a.Stdout, "%s. %d %s failed; see %s.\n",
			summary,
			len(failed), pluralize(len(failed), "item", "items"),
			failedPath,
		)
	} else {
		fmt.Fprintf(a.Stdout, "%s.\n", summary)
	}
	fmt.Fprintln(a.Stderr, "Delete the unencrypted export file when you are finished.")
	return nil
}

func uniqueImportedRulesetName(existing map[string]ruleset.Ruleset, source, addr string) string {
	prefix := slugify(source)
	if prefix == "" {
		prefix = "imported"
	}
	hostSlug := slugify(addr)
	base := prefix
	if hostSlug != "" {
		base = prefix + "-" + hostSlug
	}
	if len(base) > store.RulesetNameMaxBytes-6 {
		base = strings.TrimRight(base[:store.RulesetNameMaxBytes-6], "-")
	}
	if _, taken := existing[base]; !taken {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, taken := existing[cand]; !taken {
			return cand
		}
	}
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
