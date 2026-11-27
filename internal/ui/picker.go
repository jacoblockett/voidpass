package ui

import (
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
)

var errTextStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))

type menuItem struct {
	key       string
	label     string
	hint      string
	disabled  bool
	divider   bool
	clearable bool
}

// pickerModel is a shared huh-themed interactive field/item menu supporting
// carousel wrap-around, unselectable dividers and disabled rows, Delete-to-clear,
// Shift+Tab back, Esc exit, and inline validation errors.
type pickerModel struct {
	title       string
	items       []menuItem
	cursor      int
	theme       *huh.Theme
	help        help.Model
	enterLabel  string
	showBack    bool
	errMsg      string
	selectedKey string
	clearedKey  string
	wentBack    bool
	exited      bool
	done        bool
}

func newPickerModel(title string, items []menuItem, startKey, enterLabel string, allowBack bool, errMsg string) *pickerModel {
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

	return &pickerModel{
		title:      title,
		items:      items,
		cursor:     cursor,
		theme:      theme,
		help:       h,
		enterLabel: enterLabel,
		showBack:   allowBack,
		errMsg:     errMsg,
	}
}

func firstSelectableIndex(items []menuItem) int {
	for i, it := range items {
		if !it.disabled {
			return i
		}
	}
	return 0
}

func (m *pickerModel) Init() tea.Cmd { return nil }

func (m *pickerModel) move(delta int) {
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

func (m *pickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			if !it.disabled && it.clearable {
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

func (m *pickerModel) View() string {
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
		key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", m.enterLabel)),
		key.NewBinding(key.WithKeys("delete"), key.WithHelp("del", "clear")),
	}
	if m.showBack {
		binds = append(binds, backKeyBind)
	}
	binds = append(binds, exitKeyBind)
	return body + "\n\n" + m.help.ShortHelpView(binds)
}

func runPicker(title string, items []menuItem, startKey, enterLabel string, allowBack bool, errMsg string) (selected, cleared string, err error) {
	m := newPickerModel(title, items, startKey, enterLabel, allowBack, errMsg)
	finalModel, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return "", "", err
	}
	res := finalModel.(*pickerModel)
	if res.exited {
		return "", "", ErrExit
	}
	if res.wentBack {
		return "", "", ErrBack
	}
	return res.selectedKey, res.clearedKey, nil
}
