package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/spf13/pflag"
)

func (a *App) cmdExport(args []string) error {
	fs := pflag.NewFlagSet("export", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		outFile      string
		rulesetsOnly bool
	)
	fs.StringVarP(&outFile, "out", "o", "", "output file path (defaults to stdout)")
	fs.BoolVar(&rulesetsOnly, "rulesets-only", false, "export only named ruleset definitions")

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local store found to export")
	}

	var data []byte
	addresses := fs.Args()
	switch {
	case rulesetsOnly:
		data, err = st.ExportRulesetsOnly()
		if err != nil {
			return err
		}
	case len(addresses) > 0:
		a.setBackEnabled(a.backDepth > 0)
		masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
		if err != nil {
			return err
		}
		keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
		if err != nil {
			return err
		}
		var lids [][crypto.LookupIDSize]byte
		for _, raw := range addresses {
			norm, err := normalize.Address(raw)
			if err != nil {
				return err
			}
			// Include all profiles stored under this site via encrypted SiteTag.
			matches := st.FindSitesByAddress(keys, norm)
			for _, m := range matches {
				lids = append(lids, m.Row.LookupID)
			}
		}
		if len(lids) == 0 {
			return noticef("none of the requested sites were found in the local store")
		}
		var found int
		data, found, err = st.ExportSelective(lids, 64)
		if err != nil {
			return err
		}
		if found == 0 {
			return noticef("none of the requested sites were found in the local store")
		}
	default:
		data, err = st.ExportFull(nil)
		if err != nil {
			return err
		}
	}

	if outFile == "" {
		_, err = a.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(outFile, data, 0o600); err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	fmt.Fprintf(a.Stderr, "Exported store to %s (%d bytes).\n", outFile, len(data))
	return nil
}

func (a *App) cmdImport(args []string) error {
	fs := pflag.NewFlagSet("import", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var overwrite bool
	fs.BoolVar(&overwrite, "overwrite", false, "force incoming rows and rulesets to win conflicts")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var inFile string
	if fs.NArg() >= 1 {
		inFile = strings.TrimSpace(fs.Arg(0))
	} else {
		a.setBackEnabled(a.backDepth > 0)
		var err error
		inFile, err = a.Prompter.Input("Which export file would you like to import?", true)
		if err != nil {
			return err
		}
	}

	raw, err := os.ReadFile(inFile)
	if err != nil {
		return fmt.Errorf("read import file: %w", err)
	}
	incoming, err := store.Decode(raw)
	if err != nil {
		return fmt.Errorf("decode import file: %w", err)
	}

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

	res, err := st.Import(incoming, adoptHeader, overwrite, onConflict)
	if err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Import complete: +%d rows added, %d updated, %d kept local; +%d rulesets added, %d updated, %d skipped.\n",
		res.RowsAdded, res.RowsUpdated, res.RowsKeptLocal,
		res.RulesetsAdded, res.RulesetsUpdated, res.RulesetsSkipped)
	return nil
}
