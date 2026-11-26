package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jacoblockett/voidpass/internal/clipboard"
	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
)

// App holds wired dependencies for running the VoidPass CLI cleanly in
// production and isolated end-to-end tests.
type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	Prompter        ui.Prompter
	CopyToClipboard func(string) error
	StorePath       string
	Argon2Params    crypto.Argon2Params
	InitialChaff    int
	Now             func() time.Time
}

// NewDefaultApp creates a production VoidPass CLI instance using ~/.voidpass/store.vpdb.
func NewDefaultApp() *App {
	return &App{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Prompter:        ui.NewHuhPrompter(os.Stdin),
		CopyToClipboard: clipboard.Write,
		Argon2Params:    crypto.DefaultArgon2Params(),
		InitialChaff:    store.DefaultInitialChaff,
		Now:             time.Now,
	}
}

func (a *App) storePath() (string, error) {
	if a.StorePath != "" {
		return a.StorePath, nil
	}
	return store.DefaultPath()
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Run dispatches vp CLI arguments.
func (a *App) Run(args []string) error {
	// Extract optional global --store <path> flag anywhere before "--".
	var filtered []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		if args[i] == "--store" {
			if i+1 >= len(args) {
				return errors.New("--store requires a file path")
			}
			a.StorePath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--store=") {
			a.StorePath = strings.TrimPrefix(args[i], "--store=")
			continue
		}
		filtered = append(filtered, args[i])
	}
	args = filtered

	if len(args) == 0 {
		return a.runInteractiveHome()
	}

	switch args[0] {
	case "-h", "--help", "help":
		a.printHelp()
		return nil
	case "create":
		return a.dispatchVerbNoun("create", args[1:])
	case "get":
		return a.dispatchVerbNoun("get", args[1:])
	case "list", "ls":
		return a.dispatchList(args[1:])
	case "update":
		return a.dispatchVerbNoun("update", args[1:])
	case "delete", "rm":
		return a.dispatchVerbNoun("delete", args[1:])
	case "export":
		return a.cmdExport(args[1:])
	case "import":
		return a.cmdImport(args[1:])
	default:
		return a.cmdDerive(args)
	}
}

func (a *App) runInteractiveHome() error {
	action, err := a.Prompter.RootAction()
	if err != nil {
		return err
	}
	switch action {
	case "derive":
		return a.cmdDerive(nil)
	case "totp":
		return a.cmdDerive([]string{"--totp"})
	case "site":
		sub, err := a.Prompter.Select("Site action", []string{"create", "get", "update", "delete"})
		if err != nil {
			return err
		}
		return a.dispatchVerbNoun(sub, []string{"site"})
	case "site-info":
		return a.cmdDerive([]string{"--info"})
	case "ruleset":
		sub, err := a.Prompter.Select("Ruleset action", []string{"list", "create", "get", "update", "delete"})
		if err != nil {
			return err
		}
		if sub == "list" {
			return a.cmdListRulesets(nil)
		}
		return a.dispatchVerbNoun(sub, []string{"ruleset"})
	case "transfer":
		sub, err := a.Prompter.Select("Store transfer action", []string{"export", "import"})
		if err != nil {
			return err
		}
		if sub == "export" {
			return a.cmdExport(nil)
		}
		return a.cmdImport(nil)
	default:
		return nil
	}
}

func (a *App) dispatchVerbNoun(verb string, args []string) error {
	noun := ""
	rest := args
	if len(args) == 0 {
		var err error
		noun, err = a.Prompter.Select(fmt.Sprintf("%s what?", verb), []string{"site", "ruleset"})
		if err != nil {
			return err
		}
	} else {
		noun = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch noun {
	case "ruleset", "rulesets":
		switch verb {
		case "create":
			return a.cmdCreateRuleset(rest)
		case "get":
			return a.cmdGetRuleset(rest)
		case "update":
			return a.cmdUpdateRuleset(rest)
		case "delete":
			return a.cmdDeleteRuleset(rest)
		}
	case "site", "sites":
		switch verb {
		case "create":
			return a.cmdCreateSite(rest)
		case "get":
			return a.cmdGetSite(rest)
		case "update":
			return a.cmdUpdateSite(rest)
		case "delete":
			return a.cmdDeleteSite(rest)
		}
	case "-h", "--help":
		a.printHelp()
		return nil
	default:
		return fmt.Errorf("unknown resource %q for %q (expected 'site' or 'ruleset')", noun, verb)
	}
	return nil
}

func (a *App) dispatchList(args []string) error {
	if len(args) == 0 {
		return a.cmdListRulesets(nil)
	}
	switch strings.ToLower(args[0]) {
	case "ruleset", "rulesets":
		return a.cmdListRulesets(args[1:])
	case "site", "sites":
		return errors.New("listing sites is intentionally unsupported: VoidPass never stores plaintext site addresses on disk")
	case "-h", "--help":
		a.printHelp()
		return nil
	default:
		return fmt.Errorf("unknown resource %q for 'list' (supported: rulesets)", args[0])
	}
}

// loadStoreIfExists returns (store, true, nil) if the store file exists, or
// (nil, false, nil) if it does not exist yet.
func (a *App) loadStoreIfExists() (*store.Store, string, bool, error) {
	p, err := a.storePath()
	if err != nil {
		return nil, "", false, err
	}
	st, err := store.Load(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, p, false, nil
	}
	if err != nil {
		return nil, p, false, err
	}
	return st, p, true, nil
}

// loadOrInitStore loads the existing store or initializes a new one in memory
// (caller saves to disk when ready).
func (a *App) loadOrInitStore() (*store.Store, string, bool, error) {
	st, p, existed, err := a.loadStoreIfExists()
	if err != nil {
		return nil, p, false, err
	}
	if existed {
		return st, p, true, nil
	}
	st, err = store.New(a.Argon2Params, a.InitialChaff)
	if err != nil {
		return nil, p, false, err
	}
	return st, p, false, nil
}

func (a *App) printHelp() {
	fmt.Fprintln(a.Stdout, `VoidPass (vp) - semi-stateless CLI password manager

Usage:
  vp <address> <master_password> [flags]
  vp <command> [args] [flags]

Omit any required argument (or run bare vp) for interactive prompts.

Root Flags:
  -r, --ruleset <name>      Override ruleset for this derivation
      --rotate, --rot       Rotate site salt and copy new password
  -e, --expires <duration>  Set rotation interval (14d, 6w, 2mo, 1y)
  -t, --totp                Generate live TOTP code instead of password
  -i, --info                Display stored site metadata
  -p, --print               Print password (or TOTP code with -t) to stdout
      --store <path>        Override store path (default ~/.voidpass/store.vpdb)

Ruleset Commands:
  vp create ruleset <name> [-l N] [-c preset|chars] [-s N] [-a N:set]... [-x N:set]... [-b chars]
  vp get ruleset <name>
  vp list rulesets          (alias: ls)
  vp update ruleset <name> <master_password> [constraint flags...] [--force]
  vp delete ruleset <name> <master_password> [--force]  (alias: rm)

Site Commands:
  vp create site <address> <master_password> [-r name] [-e dur] [-u user] [-m email] [-n text|@file] [-c codes] [-t totp]
  vp get site <address> <master_password>
  vp update site <address> <master_password> [site flags...] [--append-note] [--clear-*]
  vp delete site <address> <master_password>  (alias: rm)

Portability:
  vp export [address...] [-o file] [--rulesets-only]
  vp import <file> [--overwrite]`)
}
