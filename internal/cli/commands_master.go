package cli

import (
	"errors"
	"fmt"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

const updateMasterWarning = "Warning: Changing your master password triggers an encryption seed reroll, requiring your current derived passwords to be saved to the VoidPass store in order to preserve them. This isn't inherently dangerous but does pose risk. It is recommended that you rotate each of your passwords as soon as possible to clear them from disk."

func (a *App) cmdUpdateMaster(args []string) error {
	fs := pflag.NewFlagSet("update master", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp update master",
		"Change your VoidPass master password and re-encrypt stored profiles.",
		nil,
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local store found")
	}

	printWarning(a.Stderr, updateMasterWarning)
	fmt.Fprintln(a.Stderr)

	var (
		currentPW string
		oldKR     *store.Keyring
		newPW     string
		newPWNote string
	)

	step := 0
	for step < 4 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			ok, err := a.Prompter.Confirm("Proceed?", "")
			if err != nil {
				return err
			}
			if !ok {
				return noticef("master password update canceled")
			}
			step = 1

		case 1:
			a.setBackEnabled(true)
			currentPW, err = a.Prompter.MasterPassword("Enter your current master password:")
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return err
			}
			oldKR, err = st.DeriveKeyring(currentPW)
			if err != nil {
				return err
			}
			if len(st.ListProfiles(oldKR)) == 0 {
				return fmt.Errorf("no profiles could be decrypted with that master password; store was not modified")
			}
			newPWNote = ""
			step = 2

		case 2:
			a.setBackEnabled(true)
			newPW, err = a.Prompter.Secret("Enter your new master password:", newPWNote)
			newPWNote = ""
			if errors.Is(err, ui.ErrBack) {
				step = 1
				continue
			}
			if err != nil {
				return err
			}
			if newPW == currentPW {
				if a.Prompter.IsInteractive() {
					newPWNote = "New master password must differ from your current master password."
					continue
				}
				return fmt.Errorf("new master password must differ from current master password")
			}
			step = 3

		case 3:
			a.setBackEnabled(true)
			confirmPW, err := a.Prompter.Secret("Confirm your new master password:", "")
			if errors.Is(err, ui.ErrBack) {
				step = 2
				continue
			}
			if err != nil {
				return err
			}
			if confirmPW != newPW {
				if a.Prompter.IsInteractive() {
					newPWNote = "New master passwords did not match. Try again."
					step = 2
					continue
				}
				return fmt.Errorf("new master passwords do not match")
			}
			step = 4
		}
	}

	statelessRoot := crypto.DeriveStatelessMasterKey(currentPW)
	count, err := st.Rekey(oldKR, newPW, a.InitialChaff, func(row store.Row, payload crypto.EnvelopePayload) (string, error) {
		credSeed := normalize.CredentialSeed(payload.Username, payload.Email)
		r := row
		return a.derivePasswordForRowFromRoot(st, statelessRoot, payload.Target, credSeed, "", &r, payload, true)
	})
	if err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Updated master password for %d %s.\n", count, pluralize(count, "profile", "profiles"))
	return nil
}
