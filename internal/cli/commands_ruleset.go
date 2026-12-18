package cli

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

func (a *App) cmdCreateRuleset(args []string) error {
	fs := pflag.NewFlagSet("create ruleset", pflag.ContinueOnError)

	var (
		length          int
		charsetSpec     string
		sameCharMaxList []string
		atLeastList     []string
		atMostList      []string
	)
	fs.IntVarP(&length, "length", "l", 0, "exact password length")
	fs.StringVarP(&charsetSpec, "charset", "c", "", "charset preset or literal characters")
	fs.StringArrayVarP(&sameCharMaxList, "same-char-max", "s", nil, "repeatable repeat-cap constraint N:class|chars (or N for full charset)")
	fs.StringArrayVarP(&atLeastList, "at-least", "a", nil, "repeatable minimum constraint N:class|chars")
	fs.StringArrayVarP(&atMostList, "at-most", "x", nil, "repeatable maximum constraint N:class|chars")
	a.configureFlagSet(
		fs,
		"vp create ruleset <name> [flags]",
		"Create a reusable password policy ruleset.",
		[]argDoc{
			{Name: "name", Desc: "Unique name for the new ruleset."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, _, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	anyFlag := fs.Changed("length") || fs.Changed("charset") || fs.Changed("same-char-max") ||
		fs.Changed("at-least") || fs.Changed("at-most")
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
			name, err = a.promptNewRulesetName(st)
			if err != nil {
				return err
			}
			step = 1

		case 1:
			if !anyFlag {
				a.setBackEnabled(a.backDepth > 0 || promptedName)
				r, err = a.Prompter.RulesetBuilder(name, nil)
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
				if fs.Changed("length") && length < 1 {
					return fmt.Errorf("length must be >= 1")
				}
				if fs.Changed("charset") && strings.TrimSpace(charsetSpec) == "" {
					return fmt.Errorf("charset cannot be empty")
				}
				r, err = buildRulesetFromFlags(length, charsetSpec, sameCharMaxList, atLeastList, atMostList)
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
	fmt.Fprintf(a.Stdout, "Created ruleset %q.\n", name)
	return nil
}

func (a *App) cmdGetRuleset(args []string) error {
	fs := pflag.NewFlagSet("get ruleset", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp get ruleset <name>",
		"Display the length, charset, and constraints of a named ruleset.",
		[]argDoc{
			{Name: "name", Desc: "Name of the ruleset to inspect."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	args = fs.Args()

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

	rows := []kvRow{
		{Label: "Name", Lines: []string{name}},
		{Label: "Length", Lines: []string{strconv.Itoa(r.Length)}},
		{Label: "Charset", Lines: []string{ruleset.DisplayCharset(r.Charset)}},
	}
	if lines := formatConstraintLines(r.SameCharMaxConstraints); len(lines) > 0 {
		rows = append(rows, kvRow{Label: "Same-char max", Lines: lines})
	}
	if lines := formatConstraintLines(r.AtLeastConstraints); len(lines) > 0 {
		rows = append(rows, kvRow{Label: "At least", Lines: lines})
	}
	if lines := formatConstraintLines(r.AtMostConstraints); len(lines) > 0 {
		rows = append(rows, kvRow{Label: "At most", Lines: lines})
	}
	writeAlignedKV(a.Stdout, rows)
	return nil
}

func formatConstraintLines(cs []ruleset.IterationConstraint) []string {
	if len(cs) == 0 {
		return nil
	}
	lines := make([]string, len(cs))
	for i, c := range cs {
		lines[i] = fmt.Sprintf("%d of %s", c.Iterations, ruleset.DisplayCharset(c.Charset))
	}
	return lines
}

func (a *App) cmdListRulesets(args []string) error {
	fs := pflag.NewFlagSet("list rulesets", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp list rulesets",
		"List the names of all custom rulesets in your local store.",
		nil,
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists || len(st.Rulesets) == 0 {
		fmt.Fprintln(a.Stdout, "No custom rulesets stored.")
		return nil
	}
	for _, name := range sortedRulesetNames(st) {
		fmt.Fprintln(a.Stdout, name)
	}
	return nil
}

func (a *App) cmdUpdateRuleset(args []string) error {
	fs := pflag.NewFlagSet("update ruleset", pflag.ContinueOnError)

	var (
		length          int
		charsetSpec     string
		sameCharMaxList []string
		atLeastList     []string
		atMostList      []string
		force           bool
	)
	fs.IntVarP(&length, "length", "l", 0, "exact password length")
	fs.StringVarP(&charsetSpec, "charset", "c", "", "charset preset or literal characters")
	fs.StringArrayVarP(&sameCharMaxList, "same-char-max", "s", nil, "replace repeat-cap constraints N:class|chars (or N for full charset)")
	fs.StringArrayVarP(&atLeastList, "at-least", "a", nil, "replace minimum constraints N:class|chars")
	fs.StringArrayVarP(&atMostList, "at-most", "x", nil, "replace maximum constraints N:class|chars")
	fs.BoolVar(&force, "force", false, "update even when active profiles reference this ruleset")
	a.configureFlagSet(
		fs,
		"vp update ruleset <name> [flags]",
		"Update constraints on an existing named ruleset.",
		[]argDoc{
			{Name: "name", Desc: "Name of the ruleset to update."},
		},
	)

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
		fs.Changed("at-least") || fs.Changed("at-most")
	promptedName := fs.NArg() == 0

	var (
		name        string
		existing    ruleset.Ruleset
		updated     ruleset.Ruleset
		builderSeed *ruleset.Ruleset
		masterPW    string
		kr          *store.Keyring
		refs        int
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
				updated, err = a.Prompter.RulesetBuilder(name, builderSeed)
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
					updated.SameCharMaxConstraints = nil
					for _, spec := range sameCharMaxList {
						c, err := parseSCMFlag(spec, updated.Charset)
						if err != nil {
							return err
						}
						updated.SameCharMaxConstraints = append(updated.SameCharMaxConstraints, c)
					}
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
			kr, err = st.DeriveKeyring(masterPW)
			if err != nil {
				return err
			}
			refs = st.CountRealRulesetRefs(kr, name)
			if refs > 0 {
				step = 3
			} else {
				step = 4
			}

		case 3:
			a.setBackEnabled(true)
			ok, err := a.Prompter.Confirm(
				fmt.Sprintf("%d %s reference ruleset %q. Update anyway?", refs, pluralize(refs, "profile", "profiles"), name),
				"Updating constraints will change the derived password for every bound profile.",
			)
			if errors.Is(err, ui.ErrBack) {
				step = 2
				continue
			}
			if err != nil {
				return err
			}
			if !ok {
				return noticef("update canceled: %d active %s reference %q (pass --force to update anyway)", refs, pluralize(refs, "profile", "profiles"), name)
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

	var force bool
	fs.BoolVar(&force, "force", false, "delete even if profiles reference this ruleset (reverts them to default)")
	a.configureFlagSet(
		fs,
		"vp delete ruleset <name> [--force]",
		"Delete a named ruleset from your local store.",
		[]argDoc{
			{Name: "name", Desc: "Name of the ruleset to delete."},
		},
	)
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
	kr, err := st.DeriveKeyring(masterPW)
	if err != nil {
		return err
	}

	refs := st.CountRealRulesetRefs(kr, name)
	if refs > 0 && !force {
		return noticef("cannot delete ruleset %q: %d active %s still reference it (pass --force to revert them to default)", name, refs, pluralize(refs, "profile", "profiles"))
	}

	cleared, err := st.ClearRealRulesetRefs(kr, name)
	if err != nil {
		return err
	}
	delete(st.Rulesets, name)
	if err := st.MutateChaff(kr); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}
	_ = cleared
	fmt.Fprintf(a.Stdout, "Deleted ruleset %q.\n", name)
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

func parseSCMFlag(spec, defaultCharset string) (ruleset.IterationConstraint, error) {
	if strings.Contains(spec, ":") {
		return ruleset.ParseConstraint("SCM", spec)
	}
	n, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil || n < 1 {
		return ruleset.IterationConstraint{}, fmt.Errorf("invalid same-char max constraint %q (expected N:class|chars or N >= 1)", spec)
	}
	return ruleset.IterationConstraint{
		Type:       "SCM",
		Iterations: n,
		Charset:    ruleset.DedupeString(defaultCharset),
	}, nil
}

func (a *App) promptNewRulesetName(st *store.Store) (string, error) {
	return a.Prompter.Input("What would you like to name this ruleset?", func(s string) error {
		n := strings.TrimSpace(s)
		if err := validateRulesetName(n); err != nil {
			return err
		}
		if _, exists := st.Rulesets[n]; exists {
			return fmt.Errorf("ruleset %q already exists", n)
		}
		return nil
	})
}

func (a *App) createRulesetInteractive(st *store.Store, storePath string) (string, error) {
	var (
		name string
		r    ruleset.Ruleset
		err  error
	)
	step := 0
	for step < 2 {
		switch step {
		case 0:
			a.setBackEnabled(true)
			name, err = a.promptNewRulesetName(st)
			if err != nil {
				return "", err
			}
			step = 1

		case 1:
			a.setBackEnabled(true)
			r, err = a.Prompter.RulesetBuilder(name, nil)
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return "", err
			}
			step = 2
		}
	}

	if err := ruleset.CheckSatisfiable(r); err != nil {
		return "", fmt.Errorf("ruleset %q is unsatisfiable: %w", name, err)
	}
	st.Rulesets[name] = r
	if err := st.Save(storePath); err != nil {
		return "", err
	}
	return name, nil
}

func buildRulesetFromFlags(length int, charsetSpec string, scmList, atLeastList, atMostList []string) (ruleset.Ruleset, error) {
	r := ruleset.Ruleset{
		Length:               length,
		PasswordTTLIncrement: 3,
		PasswordTTLUnit:      1,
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

	var deferredSCMs []int
	for _, spec := range scmList {
		if strings.Contains(spec, ":") {
			c, err := ruleset.ParseConstraint("SCM", spec)
			if err != nil {
				return ruleset.Ruleset{}, err
			}
			r.SameCharMaxConstraints = append(r.SameCharMaxConstraints, c)
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(spec))
		if err != nil || n < 1 {
			return ruleset.Ruleset{}, fmt.Errorf("invalid same-char max constraint %q (expected N:class|chars or N >= 1)", spec)
		}
		deferredSCMs = append(deferredSCMs, n)
	}

	var cs string
	if strings.TrimSpace(charsetSpec) != "" {
		cs = ruleset.ResolveCharset(charsetSpec)
		if len(cs) == 0 {
			return ruleset.Ruleset{}, fmt.Errorf("charset cannot be empty")
		}
	} else {
		var err error
		cs, err = ruleset.InferMinimalCharset(r.AtLeastConstraints, r.AtMostConstraints, r.SameCharMaxConstraints)
		if err != nil {
			return ruleset.Ruleset{}, err
		}
	}
	r.Charset = cs
	for _, n := range deferredSCMs {
		r.SameCharMaxConstraints = append(r.SameCharMaxConstraints, ruleset.IterationConstraint{
			Type:       "SCM",
			Iterations: n,
			Charset:    ruleset.DedupeString(cs),
		})
	}
	return ruleset.InferMinimalDefaults(r)
}

func sortedRulesetNames(st *store.Store) []string {
	names := make([]string, 0, len(st.Rulesets))
	for k := range st.Rulesets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
