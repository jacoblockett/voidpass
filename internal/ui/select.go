package ui

import (
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

const selectMaxVisible = 15

// selectModel is a huh-themed Bubble Tea select list with / filtering that
// always resets cursor and scroll offset to 0 when the filter narrows, keeping
// all matching options visible from the top.
type selectModel struct {
	title      string
	options    []string
	filtered   []string
	cursor     int
	offset     int
	maxVisible int
	filtering  bool
	filter     textinput.Model
	theme      *huh.Theme
	help       help.Model
	showBack   bool
	selected   string
	wentBack   bool
	exited     bool
	done       bool
}

func newSelectModel(title string, options []string, allowBack bool) *selectModel {
	theme := huh.ThemeCharm()
	styles := theme.Focused

	ti := textinput.New()
	ti.Prompt = "/"
	ti.PromptStyle = styles.TextInput.Prompt
	ti.TextStyle = styles.TextInput.Text
	ti.PlaceholderStyle = styles.TextInput.Placeholder
	ti.Cursor.Style = styles.TextInput.Cursor
	ti.Cursor.TextStyle = styles.TextInput.CursorText

	h := help.New()
	h.Styles = theme.Help

	opts := append([]string(nil), options...)
	return &selectModel{
		title:      title,
		options:    opts,
		filtered:   opts,
		maxVisible: selectMaxVisible,
		filter:     ti,
		theme:      theme,
		help:       h,
		showBack:   allowBack,
	}
}

func (m *selectModel) Init() tea.Cmd { return nil }

func (m *selectModel) applyFilter() {
	q := strings.ToLower(m.filter.Value())
	if q == "" {
		m.filtered = m.options
	} else {
		matched := make([]string, 0, len(m.options))
		for _, opt := range m.options {
			if strings.Contains(strings.ToLower(opt), q) {
				matched = append(matched, opt)
			}
		}
		m.filtered = matched
	}
	m.cursor = 0
	m.offset = 0
}

func (m *selectModel) clampView() {
	n := len(m.filtered)
	if n == 0 {
		m.cursor = 0
		m.offset = 0
		return
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+m.maxVisible {
		m.offset = m.cursor - m.maxVisible + 1
	}
	maxOffset := n - m.maxVisible
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.offset > maxOffset {
		m.offset = maxOffset
	}
	if m.offset < 0 {
		m.offset = 0
	}
}

func (m *selectModel) move(delta int) {
	if len(m.filtered) == 0 {
		return
	}
	m.cursor += delta
	m.clampView()
}

func (m *selectModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		if m.filtering {
			var cmd tea.Cmd
			m.filter, cmd = m.filter.Update(msg)
			return m, cmd
		}
		return m, nil
	}

	if km.Type == tea.KeyCtrlC {
		m.exited = true
		m.done = true
		return m, tea.Quit
	}

	if m.filtering {
		switch km.Type {
		case tea.KeyEsc:
			m.filtering = false
			m.filter.Blur()
			if len(m.filtered) == 0 {
				m.filter.SetValue("")
				m.applyFilter()
			}
			return m, nil
		case tea.KeyEnter:
			if len(m.filtered) > 0 {
				m.selected = m.filtered[m.cursor]
				m.done = true
				return m, tea.Quit
			}
			return m, nil
		case tea.KeyUp, tea.KeyCtrlP:
			m.move(-1)
			return m, nil
		case tea.KeyDown, tea.KeyCtrlN:
			m.move(1)
			return m, nil
		case tea.KeyPgUp:
			m.move(-m.maxVisible)
			return m, nil
		case tea.KeyPgDown:
			m.move(m.maxVisible)
			return m, nil
		}

		prev := m.filter.Value()
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(msg)
		if m.filter.Value() != prev {
			m.applyFilter()
		}
		return m, cmd
	}

	switch km.Type {
	case tea.KeyEsc:
		if m.filter.Value() != "" {
			m.filter.SetValue("")
			m.applyFilter()
			return m, nil
		}
		m.exited = true
		m.done = true
		return m, tea.Quit
	case tea.KeyShiftTab:
		if m.filter.Value() == "" && m.showBack {
			m.wentBack = true
			m.done = true
			return m, tea.Quit
		}
		return m, nil
	case tea.KeyUp, tea.KeyCtrlP:
		m.move(-1)
	case tea.KeyDown, tea.KeyCtrlN:
		m.move(1)
	case tea.KeyPgUp:
		m.move(-m.maxVisible)
	case tea.KeyPgDown:
		m.move(m.maxVisible)
	case tea.KeyHome:
		m.cursor = 0
		m.clampView()
	case tea.KeyEnd:
		m.cursor = len(m.filtered) - 1
		m.clampView()
	case tea.KeyEnter:
		if len(m.filtered) > 0 {
			m.selected = m.filtered[m.cursor]
			m.done = true
			return m, tea.Quit
		}
	default:
		switch km.String() {
		case "/":
			m.filtering = true
			return m, m.filter.Focus()
		case "k":
			m.move(-1)
		case "j":
			m.move(1)
		}
	}

	return m, nil
}

func (m *selectModel) View() string {
	if m.done {
		return ""
	}

	styles := m.theme.Focused
	var b strings.Builder

	switch {
	case m.filtering:
		b.WriteString(m.filter.View())
	case m.filter.Value() != "":
		b.WriteString(styles.Description.Render("/" + m.filter.Value()))
	default:
		b.WriteString(styles.Title.Render(m.title))
	}
	b.WriteByte('\n')

	selector := styles.SelectSelector.Render()
	indent := "  "

	if len(m.filtered) == 0 {
		b.WriteString(indent + hintStyle.Render("No matches"))
		b.WriteByte('\n')
	} else {
		end := m.offset + m.maxVisible
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		for i := m.offset; i < end; i++ {
			opt := m.filtered[i]
			if i == m.cursor {
				b.WriteString(selector + styles.SelectedOption.Render(opt))
			} else {
				b.WriteString(indent + styles.Option.Render(opt))
			}
			b.WriteByte('\n')
		}
	}

	body := styles.Base.Render(strings.TrimRight(b.String(), "\n"))

	binds := []key.Binding{
		key.NewBinding(key.WithKeys("up"), key.WithHelp("↑", "up")),
		key.NewBinding(key.WithKeys("down"), key.WithHelp("↓", "down")),
	}
	switch {
	case m.filtering:
		binds = append(binds,
			key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "set filter")),
			key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select")),
		)
	case m.filter.Value() != "":
		binds = append(binds,
			key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter")),
			key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "clear filter")),
			key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select")),
		)
	default:
		binds = append(binds,
			key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter")),
			key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select")),
		)
		if m.showBack {
			binds = append(binds, backKeyBind)
		}
		binds = append(binds, exitKeyBind)
	}

	return body + "\n\n" + m.help.ShortHelpView(binds)
}

func runSelect(title string, options []string, allowBack bool) (string, error) {
	m := newSelectModel(title, options, allowBack)
	finalModel, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return "", err
	}
	res := finalModel.(*selectModel)
	if res.exited {
		return "", ErrExit
	}
	if res.wentBack {
		return "", ErrBack
	}
	return res.selected, nil
}
