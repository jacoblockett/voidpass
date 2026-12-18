package ui

import (
	"fmt"
	"strings"

	"github.com/jacoblockett/voidpass/internal/duration"
)

func buildProfileMenuItems(state ProfilePromptInput, rulesetNames []string) []menuItem {
	items := make([]menuItem, 0, 11)

	items = append(items,
		menuItem{key: "label", label: "Label", hint: state.Label, clearable: true},
		menuItem{key: "username", label: "Username", hint: state.Username, clearable: true},
		menuItem{key: "email", label: "Email", hint: state.Email, clearable: true},
	)

	if len(rulesetNames) == 0 {
		items = append(items, menuItem{
			key:      "ruleset",
			label:    "Ruleset",
			hint:     "no custom rulesets available",
			disabled: true,
		})
	} else {
		items = append(items, menuItem{
			key:       "ruleset",
			label:     "Ruleset",
			hint:      state.Ruleset,
			clearable: true,
		})
	}

	expHint := ""
	if state.Expires != "" {
		if sp, err := duration.Parse(state.Expires); err == nil {
			expHint = sp.LongString()
		}
	}

	items = append(items,
		menuItem{key: "expires", label: "Expiration interval", hint: expHint, clearable: true},
		menuItem{key: "password", label: "Password", hint: passwordHint(state.SavedPassword), clearable: true},
		menuItem{key: "note", label: "Notes", hint: truncateHint(state.Note, 16), clearable: true},
		menuItem{key: "recovery", label: "2FA recovery codes", hint: truncateHint(strings.Join(state.RecoveryCodes, ", "), 16), clearable: true},
		menuItem{key: "totp", label: "TOTP secret or setup URI", hint: truncateHint(state.TOTP, 16), clearable: true},
		menuItem{key: "divider", disabled: true, divider: true},
		menuItem{key: "save", label: "Save"},
	)

	return items
}

func runProfileMenu(profileLabel string, state ProfilePromptInput, rulesetNames []string, startKey string, allowBack bool, errMsg string) (selected, cleared string, err error) {
	title := fmt.Sprintf("Select a field to edit for %s:", profileLabel)
	return runPicker(title, buildProfileMenuItems(state, rulesetNames), startKey, "edit", allowBack, errMsg)
}
