package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

func (a *App) cmdCreateRuleset(args []string) error {
	fs := pflag.NewFlagSet("create ruleset", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		length      int
		charsetSpec string
		sameCharMax int
		atLeastList []string
		atMostList  []string
		banChars    string
	)
	fs.IntVarP(&length, "length", "l", 0, "exact password length")
	fs.StringVarP(&charsetSpec, "charset", "c", "", "charset preset or literal characters")
	fs.IntVarP(&sameCharMax, "same-char-max", "s", 0, "max occurrences of any single character (0 = unlimited)")
	fs.StringArrayVarP(&atLeastList, "at-least", "a", nil, "repeatable minimum constraint N:class|chars")
	fs.StringArrayVarP(&atMostList, "at-most", "x", nil, "repeatable maximum constraint N:class|chars")
	fs.StringVarP(&banChars, "ban", "b", "", "banned characters (shorthand for --at-most 0:<chars>)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	anyFlag := fs.Changed("length") || fs.Changed("charset") || fs.Changed("same-char-max") ||
		fs.Changed("at-least") || fs.Changed("at-most") || fs.Changed("ban")
	promptedName := fs.NArg() == 0

	var (
		name string
		r    ruleset.Ruleset
	)
	step := 0
	if !promptedName {
		name = strings.TrimSpace(fs.Arg(0))
		if err := validateRulesetName(name); err != nil {
			return err
		}
		if _, exists := st.Rulesets[name]; exists {
			return fmt.Errorf("ruleset %q already exists", name)
		}
		step = 1
	}

	for step < 2 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			name, err = a.Prompter.Input("What would you like to name this ruleset?", true)
			if err != nil {
				return err
			}
			if err := validateRulesetName(name); err != nil {
				return err
			}
			if _, exists := st.Rulesets[name]; exists {
				return fmt.Errorf("ruleset %q already exists", name)
			}
			step = 1

		case 1:
			if !anyFlag {
				a.setBackEnabled(a.backDepth > 0 || promptedName)
				r, err = a.Prompter.RulesetBuilder(nil)
				if errors.Is(err, ui.ErrBack) {
					if promptedName {
						step = 0
						continue
					}
					return err
				}
				if err != nil {
					return err
				}
			} else {
				if length <= 0 {
					length = 12
				}
				if charsetSpec == "" {
					charsetSpec = "alnum-symbols"
				}
				r, err = buildRulesetFromFlags(length, charsetSpec, sameCharMax, atLeastList, atMostList, banChars)
				if err != nil {
					return err
				}
			}
			step = 2
		}
	}

	if err := ruleset.CheckSatisfiable(r); err != nil {
		return fmt.Errorf("ruleset %q is unsatisfiable: %w", name, err)
	}

	st.Rulesets[name] = r
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Created ruleset %q (length %d).\n", name, r.Length)
	return nil
}

func (a *App) cmdGetRuleset(args []string) error {
	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists || len(st.Rulesets) == 0 {
		return noticef("no custom rulesets found")
	}

	var name string
	if len(args) >= 1 {
		name = strings.TrimSpace(args[0])
	} else {
		a.setBackEnabled(a.backDepth > 0)
		name, err = a.Prompter.Select("Which ruleset would you like to view?", sortedRulesetNames(st))
		if err != nil {
			return err
		}
	}

	r, ok := st.Rulesets[name]
	if !ok {
		return noticef("ruleset %q not found", name)
	}

	fmt.Fprintf(a.Stdout, "Ruleset: %s\n", name)
	fmt.Fprintf(a.Stdout, "Length: %d\n", r.Length)
	fmt.Fprintf(a.Stdout, "Charset (%d chars): %s\n", len([]rune(r.Charset)), r.Charset)
	if r.SameCharMax > 0 {
		fmt.Fprintf(a.Stdout, "Same-char max: %d\n", r.SameCharMax)
	} else {
		fmt.Fprintf(a.Stdout, "Same-char max: unlimited\n")
	}
	for _, c := range r.AtLeastConstraints {
		fmt.Fprintf(a.Stdout, "At least: %d of %s\n", c.Iterations, c.Charset)
	}
	for _, c := range r.AtMostConstraints {
		if c.Iterations == 0 {
			fmt.Fprintf(a.Stdout, "Banned: %s\n", c.Charset)
		} else {
			fmt.Fprintf(a.Stdout, "At most: %d of %s\n", c.Iterations, c.Charset)
		}
	}
	return nil
}

func (a *App) cmdListRulesets(_ []string) error {
	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists || len(st.Rulesets) == 0 {
		fmt.Fprintln(a.Stdout, "No custom rulesets stored. (Built-in default: length 12, printable ASCII, >=1 upper/lower/digit/symbol.)")
		return nil
	}
	for _, name := range sortedRulesetNames(st) {
		r := st.Rulesets[name]
		fmt.Fprintf(a.Stdout, "%s\tlength=%d\tcharset=%d\talc=%d\tamc=%d\tscm=%d\n",
			name, r.Length, len([]rune(r.Charset)), len(r.AtLeastConstraints), len(r.AtMostConstraints), r.SameCharMax)
	}
	return nil
}

func (a *App) cmdUpdateRuleset(args []string) error {
	fs := pflag.NewFlagSet("update ruleset", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		length      int
		charsetSpec string
		sameCharMax int
		atLeastList []string
		atMostList  []string
		banChars    string
		force       bool
	)
	fs.IntVarP(&length, "length", "l", 0, "exact password length")
	fs.StringVarP(&charsetSpec, "charset", "c", "", "charset preset or literal characters")
	fs.IntVarP(&sameCharMax, "same-char-max", "s", 0, "max occurrences of any single character (0 = unlimited)")
	fs.StringArrayVarP(&atLeastList, "at-least", "a", nil, "replace minimum constraints N:class|chars")
	fs.StringArrayVarP(&atMostList, "at-most", "x", nil, "replace maximum constraints N:class|chars")
	fs.StringVarP(&banChars, "ban", "b", "", "banned characters (adds --at-most 0:<chars>)")
	fs.BoolVar(&force, "force", false, "update even when active sites reference this ruleset")

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists || len(st.Rulesets) == 0 {
		return noticef("no custom rulesets found")
	}

	anyFlag := fs.Changed("length") || fs.Changed("charset") || fs.Changed("same-char-max") ||
		fs.Changed("at-least") || fs.Changed("at-most") || fs.Changed("ban")
	promptedName := fs.NArg() == 0

	var (
		name         string
		existing     ruleset.Ruleset
		updated      ruleset.Ruleset
		builderSeed  *ruleset.Ruleset
		masterPW     string
		keys         *crypto.StoreKeys
		refs         int
	)

	step := 0
	if !promptedName {
		name = strings.TrimSpace(fs.Arg(0))
		var ok bool
		existing, ok = st.Rulesets[name]
		if !ok {
			return noticef("ruleset %q not found", name)
		}
		builderSeed = &existing
		step = 1
	}

	for step < 4 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			name, err = a.Prompter.Select("Which ruleset would you like to update?", sortedRulesetNames(st))
			if err != nil {
				return err
			}
			var ok bool
			existing, ok = st.Rulesets[name]
			if !ok {
				return noticef("ruleset %q not found", name)
			}
			builderSeed = &existing
			step = 1

		case 1:
			updated = existing
			if !anyFlag {
				a.setBackEnabled(a.backDepth > 0 || promptedName)
				updated, err = a.Prompter.RulesetBuilder(builderSeed)
				if errors.Is(err, ui.ErrBack) {
					if promptedName {
						step = 0
						continue
					}
					return err
				}
				if err != nil {
					return err
				}
				saved := updated
				builderSeed = &saved
			} else {
				if fs.Changed("length") {
					updated.Length = length
				}
				if fs.Changed("charset") {
					updated.Charset = ruleset.ResolveCharset(charsetSpec)
				}
				if fs.Changed("same-char-max") {
					updated.SameCharMax = sameCharMax
				}
				if fs.Changed("at-least") {
					updated.AtLeastConstraints = nil
					for _, spec := range atLeastList {
						c, err := ruleset.ParseConstraint("ALC", spec)
						if err != nil {
							return err
						}
						updated.AtLeastConstraints = append(updated.AtLeastConstraints, c)
					}
				}
				if fs.Changed("at-most") || fs.Changed("ban") {
					if fs.Changed("at-most") {
						updated.AtMostConstraints = nil
						for _, spec := range atMostList {
							c, err := ruleset.ParseConstraint("AMC", spec)
							if err != nil {
								return err
							}
							updated.AtMostConstraints = append(updated.AtMostConstraints, c)
						}
					}
					if fs.Changed("ban") && banChars != "" {
						updated.AtMostConstraints = append(updated.AtMostConstraints, ruleset.IterationConstraint{
							Type:       "AMC",
							Iterations: 0,
							Charset:    ruleset.DedupeString(banChars),
						})
					}
				}
			}

			if err := ruleset.CheckSatisfiable(updated); err != nil {
				return fmt.Errorf("updated ruleset %q is unsatisfiable: %w", name, err)
			}
			if force {
				step = 4
			} else {
				step = 2
			}

		case 2:
			a.setBackEnabled(a.backDepth > 0 || promptedName || !anyFlag)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if !anyFlag {
					step = 1
					continue
				}
				if promptedName {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}
			keys, err = crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
			if err != nil {
				return err
			}
			refs = st.CountRealRulesetRefs(keys, name)
			if refs > 0 {
				step = 3
			} else {
				step = 4
			}

		case 3:
			a.setBackEnabled(true)
			ok, err := a.Prompter.Confirm(
				fmt.Sprintf("%d site(s) reference ruleset %q. Update anyway?", refs, name),
				"Updating constraints will change the derived password for every bound site.",
			)
			if errors.Is(err, ui.ErrBack) {
				step = 2
				continue
			}
			if err != nil {
				return err
			}
			if !ok {
				return noticef("update canceled: %d active site(s) reference %q (pass --force to update anyway)", refs, name)
			}
			step = 4
		}
	}

	st.Rulesets[name] = updated
	if err := st.Save(storePath); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated ruleset %q.\n", name)
	return nil
}

func (a *App) cmdDeleteRuleset(args []string) error {
	fs := pflag.NewFlagSet("delete ruleset", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var force bool
	fs.BoolVar(&force, "force", false, "delete even if sites reference this ruleset (reverts them to default)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists || len(st.Rulesets) == 0 {
		return noticef("no custom rulesets found")
	}

	promptedName := fs.NArg() == 0
	var (
		name     string
		masterPW string
	)
	step := 0
	if !promptedName {
		name = strings.TrimSpace(fs.Arg(0))
		if _, ok := st.Rulesets[name]; !ok {
			return noticef("ruleset %q not found", name)
		}
		step = 1
	}

	for step < 2 {
		switch step {
		case 0:
			a.setBackEnabled(a.backDepth > 0)
			name, err = a.Prompter.Select("Which ruleset would you like to delete?", sortedRulesetNames(st))
			if err != nil {
				return err
			}
			if _, ok := st.Rulesets[name]; !ok {
				return noticef("ruleset %q not found", name)
			}
			step = 1

		case 1:
			a.setBackEnabled(a.backDepth > 0 || promptedName)
			masterPW, err = a.Prompter.MasterPassword("Enter your master password:")
			if errors.Is(err, ui.ErrBack) {
				if promptedName {
					step = 0
					continue
				}
				return err
			}
			if err != nil {
				return err
			}
			step = 2
		}
	}
	keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		return err
	}

	refs := st.CountRealRulesetRefs(keys, name)
	if refs > 0 && !force {
		return noticef("cannot delete ruleset %q: %d active site(s) still reference it (pass --force to revert them to default)", name, refs)
	}

	cleared, err := st.ClearRealRulesetRefs(keys, name)
	if err != nil {
		return err
	}
	delete(st.Rulesets, name)
	if err := st.MutateChaff(keys); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	if cleared > 0 {
		fmt.Fprintf(a.Stdout, "Deleted ruleset %q (%d site(s) reverted to default ruleset).\n", name, cleared)
	} else {
		fmt.Fprintf(a.Stdout, "Deleted ruleset %q.\n", name)
	}
	return nil
}

func validateRulesetName(name string) error {
	if name == "" {
		return fmt.Errorf("ruleset name cannot be empty")
	}
	if strings.EqualFold(name, "default") {
		return fmt.Errorf("ruleset name %q is reserved for the built-in default", name)
	}
	if len(name) > store.RulesetNameMaxBytes {
		return fmt.Errorf("ruleset name exceeds %d bytes", store.RulesetNameMaxBytes)
	}
	return nil
}

func buildRulesetFromFlags(length int, charsetSpec string, scm int, atLeastList, atMostList []string, banChars string) (ruleset.Ruleset, error) {
	r := ruleset.Ruleset{
		Length:               length,
		PasswordTTLIncrement: 3,
		PasswordTTLUnit:      1,
		Charset:              ruleset.ResolveCharset(charsetSpec),
		SameCharMax:          scm,
	}
	for _, spec := range atLeastList {
		c, err := ruleset.ParseConstraint("ALC", spec)
		if err != nil {
			return ruleset.Ruleset{}, err
		}
		r.AtLeastConstraints = append(r.AtLeastConstraints, c)
	}
	for _, spec := range atMostList {
		c, err := ruleset.ParseConstraint("AMC", spec)
		if err != nil {
			return ruleset.Ruleset{}, err
		}
		r.AtMostConstraints = append(r.AtMostConstraints, c)
	}
	if banChars != "" {
		r.AtMostConstraints = append(r.AtMostConstraints, ruleset.IterationConstraint{
			Type:       "AMC",
			Iterations: 0,
			Charset:    ruleset.DedupeString(banChars),
		})
	}
	return r, nil
}

func sortedRulesetNames(st *store.Store) []string {
	names := make([]string, 0, len(st.Rulesets))
	for k := range st.Rulesets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
