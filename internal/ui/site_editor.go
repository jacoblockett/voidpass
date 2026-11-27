package ui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/jacoblockett/voidpass/internal/duration"
)

type siteMenuItem struct {
	key      string
	label    string
	hint     string
	disabled bool
	divider  bool
}

type siteMenuModel struct {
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

func newSiteMenuModel(siteLabel string, state SitePromptInput, rulesetNames []string, startKey string, allowBack bool, errMsg string) *siteMenuModel {
	items := buildSiteMenuItems(state, rulesetNames)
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

	return &siteMenuModel{
		title:    fmt.Sprintf("Select a field to edit for %s:", siteLabel),
		items:    items,
		cursor:   cursor,
		theme:    theme,
		help:     h,
		showBack: allowBack,
		errMsg:   errMsg,
	}
}

func buildSiteMenuItems(state SitePromptInput, rulesetNames []string) []siteMenuItem {
	items := make([]siteMenuItem, 0, 11)

	items = append(items,
		siteMenuItem{key: "name", label: "Name", hint: state.Name},
		siteMenuItem{key: "username", label: "Username", hint: state.Username},
		siteMenuItem{key: "email", label: "Email", hint: state.Email},
	)

	if len(rulesetNames) == 0 {
		items = append(items, siteMenuItem{
			key:      "ruleset",
			label:    "Ruleset",
			hint:     "no custom rulesets available",
			disabled: true,
		})
	} else {
		items = append(items, siteMenuItem{
			key:   "ruleset",
			label: "Ruleset",
			hint:  state.Ruleset,
		})
	}

	expHint := ""
	if state.Expires != "" {
		if sp, err := duration.Parse(state.Expires); err == nil {
			expHint = sp.LongString()
		}
	}

	items = append(items,
		siteMenuItem{key: "expires", label: "Expiration interval", hint: expHint},
		siteMenuItem{key: "password", label: "Password", hint: passwordHint(state.SavedPassword)},
		siteMenuItem{key: "note", label: "Notes", hint: truncateHint(state.Note, 16)},
		siteMenuItem{key: "recovery", label: "2FA recovery codes", hint: truncateHint(strings.Join(state.RecoveryCodes, ", "), 16)},
		siteMenuItem{key: "totp", label: "TOTP secret or setup URI", hint: truncateHint(state.TOTP, 16)},
		siteMenuItem{key: "divider", disabled: true, divider: true},
		siteMenuItem{key: "save", label: "Save"},
	)

	return items
}

func firstSelectableIndex(items []siteMenuItem) int {
	for i, it := range items {
		if !it.disabled {
			return i
		}
	}
	return 0
}

func (m *siteMenuModel) Init() tea.Cmd { return nil }

func (m *siteMenuModel) move(delta int) {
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

func (m *siteMenuModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			if !it.disabled && it.key != "save" {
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

func (m *siteMenuModel) View() string {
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
		key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "edit")),
		key.NewBinding(key.WithKeys("delete"), key.WithHelp("del", "clear")),
	}
	if m.showBack {
		binds = append(binds, backKeyBind)
	}
	binds = append(binds, exitKeyBind)
	return body + "\n\n" + m.help.ShortHelpView(binds)
}

func runSiteMenu(siteLabel string, state SitePromptInput, rulesetNames []string, startKey string, allowBack bool, errMsg string) (selected, cleared string, err error) {
	m := newSiteMenuModel(siteLabel, state, rulesetNames, startKey, allowBack, errMsg)
	finalModel, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return "", "", err
	}
	res := finalModel.(*siteMenuModel)
	if res.exited {
		return "", "", ErrExit
	}
	if res.wentBack {
		return "", "", ErrBack
	}
	return res.selectedKey, res.clearedKey, nil
}
