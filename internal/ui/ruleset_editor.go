package ui

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/jacoblockett/voidpass/internal/ruleset"
)

var errTextStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))

type rulesetConstraint struct {
	kind       string // "ALC", "AMC", "SCM"
	iterations int
	charset    string
	useAllowed bool // true when bound to the ruleset's overall allowed charset
}

func (c rulesetConstraint) display(allowedCharset string) string {
	cs := c.charset
	if c.useAllowed {
		if allowedCharset != "" {
			cs = allowedCharset
		} else {
			return c.prefix() + " of Allowed characters"
		}
	}
	return c.prefix() + " of " + truncateHint(ruleset.DisplayCharset(cs), 28)
}

func (c rulesetConstraint) prefix() string {
	switch c.kind {
	case "ALC":
		return fmt.Sprintf("At least %d", c.iterations)
	case "AMC":
		return fmt.Sprintf("At most %d", c.iterations)
	default:
		return fmt.Sprintf("Same-char max %d", c.iterations)
	}
}

type rulesetMenuModel struct {
	title       string
	items       []siteMenuItem
	cursor      int
	theme       *huh.Theme
	help        help.Model
	showBack    bool
	errMsg      string
	selectedKey string
	clearedKey  string
	wentBack    bool
	exited      bool
	done        bool
}

func newRulesetMenuModel(title string, items []siteMenuItem, startKey string, allowBack bool, errMsg string) *rulesetMenuModel {
	theme := huh.ThemeCharm()
	h := help.New()
	h.Styles = theme.Help

	cursor := firstSelectableIndex(items)
	if startKey != "" {
		for i, it := range items {
			if it.key == startKey && !it.disabled {
				cursor = i
				break
			}
		}
	}

	return &rulesetMenuModel{
		title:    title,
		items:    items,
		cursor:   cursor,
		theme:    theme,
		help:     h,
		showBack: allowBack,
		errMsg:   errMsg,
	}
}

func (m *rulesetMenuModel) Init() tea.Cmd { return nil }

func (m *rulesetMenuModel) move(delta int) {
	n := len(m.items)
	if n == 0 {
		return
	}
	idx := m.cursor
	for range n {
		idx = (idx + delta + n) % n
		if !m.items[idx].disabled {
			m.cursor = idx
			return
		}
	}
}

func (m *rulesetMenuModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch km.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		m.exited = true
		m.done = true
		return m, tea.Quit
	case tea.KeyShiftTab:
		if m.showBack {
			m.wentBack = true
			m.done = true
			return m, tea.Quit
		}
	case tea.KeyUp:
		m.move(-1)
	case tea.KeyDown:
		m.move(1)
	case tea.KeyDelete:
		if m.cursor >= 0 && m.cursor < len(m.items) {
			it := m.items[m.cursor]
			if !it.disabled && it.key != "save" && it.key != "add" && it.key != "done" {
				m.clearedKey = it.key
				m.done = true
				return m, tea.Quit
			}
		}
	case tea.KeyEnter:
		if m.cursor >= 0 && m.cursor < len(m.items) && !m.items[m.cursor].disabled {
			m.selectedKey = m.items[m.cursor].key
			m.done = true
			return m, tea.Quit
		}
	default:
		switch km.String() {
		case "k":
			m.move(-1)
		case "j":
			m.move(1)
		}
	}
	return m, nil
}

func (m *rulesetMenuModel) View() string {
	if m.done {
		return ""
	}

	styles := m.theme.Focused
	var b strings.Builder
	b.WriteString(styles.Title.Render(m.title))
	b.WriteByte('\n')

	selector := styles.SelectSelector.Render()
	indent := strings.Repeat(" ", 2)

	for i, it := range m.items {
		if it.divider {
			b.WriteString(indent + divStyle.Render("─────────────────────────────"))
			b.WriteByte('\n')
			continue
		}
		if it.disabled {
			line := strikeStyle.Render(it.label)
			if it.hint != "" {
				line += "  " + hintStyle.Render(it.hint)
			}
			b.WriteString(indent + line)
			b.WriteByte('\n')
			continue
		}

		var line string
		if i == m.cursor {
			line = selector + styles.SelectedOption.Render(it.label)
		} else {
			line = indent + styles.Option.Render(it.label)
		}
		if it.hint != "" {
			line += "  " + hintStyle.Render(it.hint)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}

	body := styles.Base.Render(strings.TrimRight(b.String(), "\n"))
	if m.errMsg != "" {
		body += "\n\n" + errTextStyle.Render(m.errMsg)
	}

	binds := []key.Binding{
		key.NewBinding(key.WithKeys("up"), key.WithHelp("↑", "up")),
		key.NewBinding(key.WithKeys("down"), key.WithHelp("↓", "down")),
		key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select")),
		key.NewBinding(key.WithKeys("delete"), key.WithHelp("del", "clear")),
	}
	if m.showBack {
		binds = append(binds, backKeyBind)
	}
	binds = append(binds, exitKeyBind)
	return body + "\n\n" + m.help.ShortHelpView(binds)
}

func runRulesetMenu(title string, items []siteMenuItem, startKey string, allowBack bool, errMsg string) (selected, cleared string, err error) {
	m := newRulesetMenuModel(title, items, startKey, allowBack, errMsg)
	finalModel, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return "", "", err
	}
	res := finalModel.(*rulesetMenuModel)
	if res.exited {
		return "", "", ErrExit
	}
	if res.wentBack {
		return "", "", ErrBack
	}
	return res.selectedKey, res.clearedKey, nil
}

func rulesetToConstraints(r ruleset.Ruleset) []rulesetConstraint {
	var out []rulesetConstraint
	for _, c := range r.SameCharMaxConstraints {
		out = append(out, rulesetConstraint{kind: "SCM", iterations: c.Iterations, charset: c.Charset})
	}
	for _, c := range r.AtLeastConstraints {
		out = append(out, rulesetConstraint{kind: "ALC", iterations: c.Iterations, charset: c.Charset})
	}
	for _, c := range r.AtMostConstraints {
		out = append(out, rulesetConstraint{kind: "AMC", iterations: c.Iterations, charset: c.Charset})
	}
	return out
}

func constraintsToRuleset(length int, charset string, list []rulesetConstraint) ruleset.Ruleset {
	r := ruleset.Ruleset{
		Length:               length,
		PasswordTTLIncrement: 3,
		PasswordTTLUnit:      1,
		Charset:              charset,
	}
	for _, c := range list {
		cs := c.charset
		if c.useAllowed {
			cs = charset
		}
		ic := ruleset.IterationConstraint{
			Type:       c.kind,
			Iterations: c.iterations,
			Charset:    ruleset.DedupeString(cs),
		}
		switch c.kind {
		case "SCM":
			r.SameCharMaxConstraints = append(r.SameCharMaxConstraints, ic)
		case "ALC":
			r.AtLeastConstraints = append(r.AtLeastConstraints, ic)
		case "AMC":
			r.AtMostConstraints = append(r.AtMostConstraints, ic)
		}
	}
	return r
}

func buildRulesetTopItems(length int, charset string, constraints []rulesetConstraint) []siteMenuItem {
	lenHint := ""
	if length > 0 {
		lenHint = strconv.Itoa(length)
	}
	csHint := ""
	if charset != "" {
		csHint = truncateHint(ruleset.DisplayCharset(charset), 28)
	}
	cHint := ""
	if len(constraints) == 1 {
		cHint = "1 constraint"
	} else if len(constraints) > 1 {
		cHint = fmt.Sprintf("%d constraints", len(constraints))
	}

	return []siteMenuItem{
		{key: "length", label: "Length", hint: lenHint},
		{key: "charset", label: "Charset", hint: csHint},
		{key: "constraints", label: "Constraints", hint: cHint},
		{key: "divider", disabled: true, divider: true},
		{key: "save", label: "Save"},
	}
}

func (p *HuhPrompter) RulesetBuilder(name string, initial *ruleset.Ruleset) (ruleset.Ruleset, error) {
	if !p.IsInteractive() {
		return ruleset.Ruleset{}, fmt.Errorf("missing ruleset constraints")
	}

	length := 0
	charset := ""
	var constraints []rulesetConstraint
	if initial != nil {
		length = initial.Length
		charset = initial.Charset
		constraints = rulesetToConstraints(*initial)
	}

	title := fmt.Sprintf("Configure ruleset %q:", name)
	if name == "" {
		title = "Configure ruleset:"
	}

	focusKey := ""
	errMsg := ""
	for {
		items := buildRulesetTopItems(length, charset, constraints)
		selected, cleared, err := runRulesetMenu(title, items, focusKey, p.canBack, errMsg)
		if err != nil {
			return ruleset.Ruleset{}, err
		}
		errMsg = ""

		if cleared != "" {
			focusKey = cleared
			switch cleared {
			case "length":
				length = 0
			case "charset":
				charset = ""
			case "constraints":
				constraints = nil
			}
			continue
		}

		focusKey = selected
		switch selected {
		case "save":
			if length < 1 {
				errMsg = "Set a password length before saving."
				focusKey = "length"
				continue
			}
			if strings.TrimSpace(charset) == "" {
				errMsg = "Choose a character set before saving."
				focusKey = "charset"
				continue
			}
			built := constraintsToRuleset(length, charset, constraints)
			if err := ruleset.CheckSatisfiable(built); err != nil {
				errMsg = err.Error()
				continue
			}
			return built, nil

		case "length":
			val := ""
			if length > 0 {
				val = strconv.Itoa(length)
			}
			err := p.editInput("What length of password should be generated by this ruleset?", "", &val, func(s string) error {
				t := strings.TrimSpace(s)
				if t == "" {
					return nil
				}
				n, err := strconv.Atoi(t)
				if err != nil || n < 1 {
					return errors.New("enter a whole number >= 1")
				}
				return nil
			})
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ruleset.Ruleset{}, err
			}
			if strings.TrimSpace(val) == "" {
				length = 0
			} else {
				length, _ = strconv.Atoi(strings.TrimSpace(val))
			}

		case "charset":
			updatedCS, err := p.editCharset(charset)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ruleset.Ruleset{}, err
			}
			charset = updatedCS

		case "constraints":
			updatedList, err := p.editConstraintsMenu(name, charset, constraints)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ruleset.Ruleset{}, err
			}
			constraints = updatedList
		}
	}
}

func charsetPresetOptions(includeAllAllowed bool) []huh.Option[string] {
	opts := make([]huh.Option[string], 0, 9)
	if includeAllAllowed {
		opts = append(opts, huh.NewOption("All allowed characters", "allowed"))
	}
	opts = append(opts,
		huh.NewOption("Alphanumeric + symbols", "alnum-symbols"),
		huh.NewOption("Alphanumeric", "alnum"),
		huh.NewOption("Uppercase + Lowercase letters", "alpha"),
		huh.NewOption("Uppercase letters", "upper"),
		huh.NewOption("Lowercase letters", "lower"),
		huh.NewOption("Numbers", "numeric"),
		huh.NewOption("Symbols", "symbols"),
		huh.NewOption("Custom character set", "custom"),
	)
	return opts
}

func (p *HuhPrompter) editCharset(current string) (string, error) {
	preset := presetKeyForCharset(current)
	customCS := ""
	if preset == "custom" {
		customCS = current
	}

	for {
		sel := huh.NewSelect[string]().
			Title("Which characters do you want to use?").
			Options(charsetPresetOptions(false)...).
			Value(&preset)
		if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, true); err != nil {
			return "", err
		}
		if preset != "custom" {
			return ruleset.ResolveCharset(preset), nil
		}

		customField := huh.NewInput().
			Title("Which characters do you want to use?").
			Value(&customCS).
			Validate(func(s string) error {
				if len(ruleset.DedupeString(s)) == 0 {
					return errors.New("enter at least one character")
				}
				return nil
			})
		err := runNavForm(huh.NewForm(huh.NewGroup(customField)), customField, true)
		if errors.Is(err, ErrBack) {
			continue
		}
		if err != nil {
			return "", err
		}
		return ruleset.DedupeString(customCS), nil
	}
}

func presetKeyForCharset(cs string) string {
	if cs == "" {
		return "alnum-symbols"
	}
	name, ok := ruleset.PresetName(cs)
	if !ok {
		return "custom"
	}
	switch name {
	case "Alphanumeric + symbols":
		return "alnum-symbols"
	case "Alphanumeric":
		return "alnum"
	case "Uppercase + Lowercase letters":
		return "alpha"
	case "Uppercase letters":
		return "upper"
	case "Lowercase letters":
		return "lower"
	case "Numbers":
		return "numeric"
	case "Symbols":
		return "symbols"
	default:
		return "custom"
	}
}

func (p *HuhPrompter) editConstraintsMenu(rulesetName, allowedCharset string, initial []rulesetConstraint) ([]rulesetConstraint, error) {
	list := append([]rulesetConstraint(nil), initial...)
	title := fmt.Sprintf("Constraints for ruleset %q:", rulesetName)
	if rulesetName == "" {
		title = "Ruleset constraints:"
	}

	focusKey := ""
	for {
		items := make([]siteMenuItem, 0, len(list)+3)
		for i, c := range list {
			items = append(items, siteMenuItem{
				key:   fmt.Sprintf("c:%d", i),
				label: c.display(allowedCharset),
			})
		}
		if len(list) > 0 {
			items = append(items, siteMenuItem{key: "divider", disabled: true, divider: true})
		}
		items = append(items,
			siteMenuItem{key: "add", label: "Add constraint"},
			siteMenuItem{key: "done", label: "Done"},
		)

		selected, cleared, err := runRulesetMenu(title, items, focusKey, true, "")
		if errors.Is(err, ErrBack) {
			return list, nil
		}
		if err != nil {
			return nil, err
		}

		if strings.HasPrefix(cleared, "c:") {
			idx, _ := strconv.Atoi(strings.TrimPrefix(cleared, "c:"))
			if idx >= 0 && idx < len(list) {
				list = append(list[:idx], list[idx+1:]...)
			}
			focusKey = ""
			continue
		}

		switch {
		case selected == "done":
			return list, nil
		case selected == "add":
			c, err := p.editSingleConstraint(nil, allowedCharset)
			if errors.Is(err, ErrBack) {
				focusKey = "add"
				continue
			}
			if err != nil {
				return nil, err
			}
			list = append(list, c)
			focusKey = "add"
		case strings.HasPrefix(selected, "c:"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(selected, "c:"))
			if idx >= 0 && idx < len(list) {
				c, err := p.editSingleConstraint(&list[idx], allowedCharset)
				if errors.Is(err, ErrBack) {
					focusKey = selected
					continue
				}
				if err != nil {
					return nil, err
				}
				list[idx] = c
				focusKey = selected
			}
		}
	}
}

func constraintLiveSentence(kind, countStr, csLabel string) string {
	switch kind {
	case "ALC":
		if countStr == "" {
			return "Must have at least ..."
		}
		if csLabel == "" {
			return fmt.Sprintf("Must have at least %s ...", countStr)
		}
		return fmt.Sprintf("Must have at least %s %s", countStr, csLabel)
	case "AMC":
		if countStr == "" {
			return "Must have at most ..."
		}
		if csLabel == "" {
			return fmt.Sprintf("Must have at most %s ...", countStr)
		}
		return fmt.Sprintf("Must have at most %s %s", countStr, csLabel)
	default:
		if countStr == "" {
			return "Must not repeat the same character more than ..."
		}
		unit := "times"
		if countStr == "1" {
			unit = "time"
		}
		if csLabel == "" {
			return fmt.Sprintf("Must not repeat the same character more than %s %s from ...", countStr, unit)
		}
		return fmt.Sprintf("Must not repeat the same character more than %s %s from %s", countStr, unit, csLabel)
	}
}

func (p *HuhPrompter) editSingleConstraint(initial *rulesetConstraint, allowedCharset string) (rulesetConstraint, error) {
	kind := "ALC"
	countStr := ""
	csChoice := "allowed"
	customCS := ""

	if initial != nil {
		kind = initial.kind
		countStr = strconv.Itoa(initial.iterations)
		if initial.useAllowed {
			csChoice = "allowed"
		} else {
			csChoice = presetKeyForCharset(initial.charset)
			if csChoice == "custom" {
				customCS = initial.charset
			}
		}
	}

	step := 0
	for {
		switch step {
		case 0:
			typeField := huh.NewSelect[string]().
				Title("What kind of constraint do you want to add?").
				DescriptionFunc(func() string {
					return constraintLiveSentence(kind, "", "")
				}, &kind).
				Filtering(false).
				Options(
					huh.NewOption("Must have at least", "ALC"),
					huh.NewOption("Must have at most", "AMC"),
					huh.NewOption("Must not repeat the same character more than", "SCM"),
				).
				Value(&kind)
			if err := runNavForm(huh.NewForm(huh.NewGroup(typeField)), typeField, true); err != nil {
				return rulesetConstraint{}, err
			}
			step = 1

		case 1:
			countField := huh.NewInput().
				Title("How many characters?").
				DescriptionFunc(func() string {
					return constraintLiveSentence(kind, strings.TrimSpace(countStr), "")
				}, &countStr).
				Value(&countStr).
				Validate(func(s string) error {
					n, err := strconv.Atoi(strings.TrimSpace(s))
					if err != nil {
						return errors.New("enter a whole number")
					}
					if kind == "AMC" {
						if n < 0 {
							return errors.New("enter a whole number >= 0")
						}
					} else if n < 1 {
						return errors.New("enter a whole number >= 1")
					}
					return nil
				})
			err := runNavForm(huh.NewForm(huh.NewGroup(countField)), countField, true)
			if errors.Is(err, ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return rulesetConstraint{}, err
			}
			step = 2

		case 2:
			csField := huh.NewSelect[string]().
				Title("Which characters do you want to use?").
				DescriptionFunc(func() string {
					lbl := ""
					switch csChoice {
					case "allowed":
						lbl = "All allowed characters"
					case "custom":
						lbl = "..."
					default:
						lbl = ruleset.DisplayCharset(ruleset.ResolveCharset(csChoice))
					}
					return constraintLiveSentence(kind, strings.TrimSpace(countStr), lbl)
				}, &csChoice).
				Options(charsetPresetOptions(true)...).
				Value(&csChoice)
			err := runNavForm(huh.NewForm(huh.NewGroup(csField)), csField, true)
			if errors.Is(err, ErrBack) {
				step = 1
				continue
			}
			if err != nil {
				return rulesetConstraint{}, err
			}

			n, _ := strconv.Atoi(strings.TrimSpace(countStr))
			if csChoice == "allowed" {
				return rulesetConstraint{kind: kind, iterations: n, charset: allowedCharset, useAllowed: true}, nil
			}
			if csChoice != "custom" {
				return rulesetConstraint{kind: kind, iterations: n, charset: ruleset.ResolveCharset(csChoice)}, nil
			}
			step = 3

		case 3:
			customField := huh.NewInput().
				Title("Which characters do you want to use?").
				DescriptionFunc(func() string {
					return constraintLiveSentence(kind, strings.TrimSpace(countStr), strings.TrimSpace(customCS))
				}, &customCS).
				Value(&customCS).
				Validate(func(s string) error {
					if len(ruleset.DedupeString(s)) == 0 {
						return errors.New("enter at least one character")
					}
					return nil
				})
			err := runNavForm(huh.NewForm(huh.NewGroup(customField)), customField, true)
			if errors.Is(err, ErrBack) {
				step = 2
				continue
			}
			if err != nil {
				return rulesetConstraint{}, err
			}
			n, _ := strconv.Atoi(strings.TrimSpace(countStr))
			return rulesetConstraint{kind: kind, iterations: n, charset: ruleset.DedupeString(customCS)}, nil
		}
	}
}
