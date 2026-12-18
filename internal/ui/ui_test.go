package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/jacoblockett/voidpass/internal/ruleset"
)

func TestProfileMenuCarouselWrapAround(t *testing.T) {
	// With 0 custom rulesets, Label is idx 0, Ruleset (idx 3) stays enabled for on-the-fly creation, and divider is disabled.
	items := buildProfileMenuItems(ProfilePromptInput{}, nil)
	if items[3].key != "ruleset" || items[3].disabled {
		t.Fatalf("expected Ruleset item enabled even with 0 rulesets, got %+v", items[3])
	}
	m := newPickerModel("Select a field to edit for example.com:", items, "", "edit", true, "")
	if m.items[m.cursor].key != "label" || m.items[m.cursor].label != "Label" {
		t.Fatalf("expected initial cursor on label/Label, got %+v", m.items[m.cursor])
	}

	// Pressing Up from first enabled item wraps around to Save.
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.items[m.cursor].key != "save" {
		t.Fatalf("expected Up from top to wrap to save, got %q", m.items[m.cursor].key)
	}

	// Pressing Down from Save wraps back to label.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.items[m.cursor].key != "label" {
		t.Fatalf("expected Down from save to wrap to label, got %q", m.items[m.cursor].key)
	}

	// With custom rulesets available, default Ruleset must have empty hint (never "default").
	mWithRS := newPickerModel("Select a field to edit for example.com:", buildProfileMenuItems(ProfilePromptInput{}, []string{"bank"}), "", "edit", false, "")
	for _, it := range mWithRS.items {
		if it.key == "ruleset" && it.hint != "" {
			t.Fatalf("expected empty hint for default ruleset, got %q", it.hint)
		}
	}
	// When allowBack is false, Shift+Tab must NOT exit or abort the menu.
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if mWithRS.done || mWithRS.wentBack || mWithRS.exited {
		t.Fatalf("expected Shift+Tab to be ignored when allowBack is false")
	}
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyUp})
	if mWithRS.items[mWithRS.cursor].key != "save" {
		t.Fatalf("expected Up from top to wrap to save, got %q", mWithRS.items[mWithRS.cursor].key)
	}
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyDown})
	if mWithRS.items[mWithRS.cursor].key != "label" {
		t.Fatalf("expected Down from save to wrap to label, got %q", mWithRS.items[mWithRS.cursor].key)
	}
}

func pumpCmd(m tea.Model, cmd tea.Cmd, depth int) {
	if cmd == nil || depth > 8 {
		return
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-ch:
	case <-time.After(15 * time.Millisecond):
		return
	}
	if msg == nil {
		return
	}
	if _, quit := msg.(tea.QuitMsg); quit {
		return
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			pumpCmd(m, sub, depth+1)
		}
		return
	}
	_, next := m.Update(msg)
	pumpCmd(m, next, depth+1)
}

func sendKey(m tea.Model, km tea.KeyMsg) {
	_, cmd := m.Update(km)
	pumpCmd(m, cmd, 0)
}

func TestExpirationCombinedPromptScreen(t *testing.T) {
	numStr := "90"
	unit := "d"
	form, numField := buildExpirationForm(&numStr, &unit)
	form.WithShowHelp(false)
	m := &navModel{
		form:               form,
		firstField:         numField,
		showBack:           true,
		completeFirstEnter: func() bool { return strings.TrimSpace(numStr) == "" },
	}
	pumpCmd(m, m.Init(), 0)

	view := m.View()
	if !strings.Contains(view, "Remind me to rotate this password every (number):") || !strings.Contains(view, "Unit:") {
		t.Fatalf("expected both prompts on the same screen, got:\n%s", view)
	}

	// Enter on valid number moves focus to Unit on the same screen.
	sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.done || m.form.GetFocusedField() == numField {
		t.Fatalf("expected Enter to advance focus to Unit selector")
	}

	// Shift+Tab on Unit moves focus back to number input.
	sendKey(m, tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.done || m.wentBack || m.form.GetFocusedField() != numField {
		t.Fatalf("expected Shift+Tab on Unit to return focus to number input")
	}

	// Shift+Tab on number input returns ErrBack.
	sendKey(m, tea.KeyMsg{Type: tea.KeyShiftTab})
	if !m.wentBack || !m.done {
		t.Fatalf("expected Shift+Tab on first field to trigger wentBack")
	}

	// Clearing existing number and pressing Enter completes immediately.
	numStr = "90"
	unit = "d"
	form2, numField2 := buildExpirationForm(&numStr, &unit)
	form2.WithShowHelp(false)
	m2 := &navModel{
		form:               form2,
		firstField:         numField2,
		showBack:           true,
		completeFirstEnter: func() bool { return strings.TrimSpace(numStr) == "" },
	}
	pumpCmd(m2, m2.Init(), 0)
	sendKey(m2, tea.KeyMsg{Type: tea.KeyBackspace})
	sendKey(m2, tea.KeyMsg{Type: tea.KeyBackspace})
	sendKey(m2, tea.KeyMsg{Type: tea.KeyEnter})
	if !m2.done || m2.wentBack || m2.exited || strings.TrimSpace(numStr) != "" {
		t.Fatalf("expected blank Enter to submit immediately, numStr=%q done=%v wentBack=%v exited=%v", numStr, m2.done, m2.wentBack, m2.exited)
	}
}

func TestRulesetMenuUnprefilledAndWrapAround(t *testing.T) {
	items := buildRulesetTopItems(0, "", nil)
	if items[0].hint != "" || items[1].hint != "" || items[2].hint != "" {
		t.Fatalf("expected unprefilled empty hints on new ruleset, got %+v", items)
	}
	m := newPickerModel("Configure ruleset:", items, "", "select", false, "")
	if m.items[m.cursor].key != "length" {
		t.Fatalf("expected cursor on length, got %q", m.items[m.cursor].key)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.items[m.cursor].key != "save" {
		t.Fatalf("expected Up from length to wrap to save, got %q", m.items[m.cursor].key)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.items[m.cursor].key != "length" {
		t.Fatalf("expected Down from save to wrap to length, got %q", m.items[m.cursor].key)
	}
}

func TestSelectFilterEscDoesNotExitProgram(t *testing.T) {
	var choice string
	sel := huh.NewSelect[string]().
		Title("Select a profile:").
		Options(
			huh.NewOption("github.com", "github.com"),
			huh.NewOption("bank.example.com", "bank.example.com"),
		).
		Value(&choice)
	form := huh.NewForm(huh.NewGroup(sel)).WithShowHelp(false)
	m := &navModel{form: form, firstField: sel, showBack: true}
	pumpCmd(m, m.Init(), 0)

	// Unfiltered: help shows esc exit.
	if !strings.Contains(m.View(), "exit") {
		t.Fatalf("expected exit hint when not filtering, got:\n%s", m.View())
	}

	// Enter filter mode with '/': esc exit must disappear, and typing + Esc sets filter without exiting.
	sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	if !m.formHandlesEsc() {
		t.Fatalf("expected formHandlesEsc() true in filter mode")
	}
	if strings.Contains(m.View(), "exit") {
		t.Fatalf("expected esc exit hint hidden while filtering, got:\n%s", m.View())
	}
	sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.exited || m.done {
		t.Fatalf("Esc in filter mode must exit filter mode, not the program")
	}

	// Filter applied (ClearFilter active): help still hides esc exit, and Esc clears filter without exiting.
	if !m.formHandlesEsc() || strings.Contains(m.View(), "exit") {
		t.Fatalf("expected esc clear filter (not exit) while filter is applied, got:\n%s", m.View())
	}
	sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.exited || m.done {
		t.Fatalf("Esc with applied filter must clear filter, not exit the program")
	}

	// Filter cleared: esc exit is back and Esc now exits cleanly.
	if m.formHandlesEsc() || !strings.Contains(m.View(), "exit") {
		t.Fatalf("expected esc exit hint restored after clearing filter, got:\n%s", m.View())
	}
	sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if !m.exited || !m.done {
		t.Fatalf("expected Esc on unfiltered list to exit program")
	}
}

func TestSelectModelTypeToFilterAndConsistentEsc(t *testing.T) {
	opts := make([]string, 30)
	for i := range opts {
		opts[i] = "item-" + string(rune('a'+(i%26))) + "-" + strings.Repeat("x", i%3)
	}
	opts[1] = "github.com (Work)"
	opts[2] = "github.com (Personal)"
	opts[25] = "my-github-mirror"

	m := newSelectModel("Select a profile:", opts, true)

	// Scroll down past the viewport height (to index 22).
	for range 22 {
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	if m.cursor != 22 || m.offset == 0 {
		t.Fatalf("expected scrolled state before filter: cursor=%d offset=%d", m.cursor, m.offset)
	}

	// Just start typing "github" without '/': cursor & offset reset to 0 and all 3 matches are visible.
	for _, r := range "github" {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	if m.cursor != 0 || m.offset != 0 || len(m.filtered) != 3 {
		t.Fatalf("expected cursor=0 offset=0 len=3 after typing filter, got cursor=%d offset=%d len=%d", m.cursor, m.offset, len(m.filtered))
	}
	v := m.View()
	for _, want := range []string{"Filter:", "github.com (Work)", "github.com (Personal)", "my-github-mirror", "exit"} {
		if !strings.Contains(v, want) {
			t.Fatalf("expected %q visible in filtered view:\n%s", want, v)
		}
	}

	// Backspacing all characters restores all 30 items and hides Filter line.
	for range len("github") {
		m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	}
	if len(m.filtered) != 30 || strings.Contains(m.View(), "Filter:") {
		t.Fatalf("expected full list restored after backspace: len=%d view:\n%s", len(m.filtered), m.View())
	}

	// Type again and verify Esc ALWAYS exits consistently (no mode-switching rules).
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.exited || !m.done {
		t.Fatalf("expected Esc to exit consistently even while filtered")
	}
}

func TestProfileMenuLabelAndInputDescriptionsWithoutPlaceholders(t *testing.T) {
	items := buildProfileMenuItems(ProfilePromptInput{Label: "Work"}, nil)
	if items[0].key != "label" || items[0].label != "Label" || items[0].hint != "Work" {
		t.Fatalf("unexpected first menu item: %+v", items[0])
	}

	cases := []struct {
		name  string
		title string
		desc  string
	}{
		{
			name:  "target",
			title: "Enter a website, URL, or name for this profile:",
			desc:  "e.g. github.com, Steam, Home Wi-Fi",
		},
		{
			name:  "label",
			title: "Give this profile an optional label:",
			desc:  "Optional nickname to tell accounts apart, such as Work or Personal. Does not affect passwords.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var val string
			field := huh.NewInput().Title(tc.title).Description(tc.desc).Value(&val)
			form := huh.NewForm(huh.NewGroup(field)).WithShowHelp(false)
			m := &navModel{form: form, firstField: field, showBack: true}
			pumpCmd(m, m.Init(), 0)
			view := m.View()
			collapsedView := strings.Join(strings.Fields(strings.ReplaceAll(view, "┃", " ")), " ")
			if !strings.Contains(collapsedView, tc.title) || !strings.Contains(collapsedView, tc.desc) {
				t.Fatalf("expected title %q and description %q in view:\n%s", tc.title, tc.desc, view)
			}
			if val != "" {
				t.Fatalf("expected empty value, got %q", val)
			}
		})
	}
}

func TestResolveRulesetForSaveAndRulesetSelectOptions(t *testing.T) {
	t.Run("infers alphanumeric and length 7 from numeric and alpha constraints", func(t *testing.T) {
		r, focus, err := resolveRulesetForSave(0, "", []rulesetConstraint{
			{kind: "ALC", iterations: 3, charset: ruleset.PresetNumeric},
			{kind: "ALC", iterations: 4, charset: ruleset.PresetAlpha},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v (focus=%q)", err, focus)
		}
		if r.Length != 7 || ruleset.DisplayCharset(r.Charset) != "Alphanumeric" {
			t.Fatalf("got length=%d charset=%q, want 7 and Alphanumeric", r.Length, ruleset.DisplayCharset(r.Charset))
		}
	})

	t.Run("binds allowed-charset SCM to inferred charset", func(t *testing.T) {
		r, focus, err := resolveRulesetForSave(0, "", []rulesetConstraint{
			{kind: "ALC", iterations: 3, charset: ruleset.PresetNumeric},
			{kind: "ALC", iterations: 4, charset: ruleset.PresetAlpha},
			{kind: "SCM", iterations: 2, useAllowed: true},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v (focus=%q)", err, focus)
		}
		if r.Length != 7 || len(r.SameCharMaxConstraints) != 1 || ruleset.DisplayCharset(r.SameCharMaxConstraints[0].Charset) != "Alphanumeric" {
			t.Fatalf("unexpected ruleset with useAllowed SCM: %+v", r)
		}
	})

	t.Run("preserves explicit length when charset is unset", func(t *testing.T) {
		r, _, err := resolveRulesetForSave(10, "", []rulesetConstraint{
			{kind: "ALC", iterations: 3, charset: ruleset.PresetNumeric},
			{kind: "ALC", iterations: 4, charset: ruleset.PresetAlpha},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Length != 10 || ruleset.DisplayCharset(r.Charset) != "Alphanumeric" {
			t.Fatalf("got length=%d charset=%q, want 10 and Alphanumeric", r.Length, ruleset.DisplayCharset(r.Charset))
		}
	})

	t.Run("preserves explicit charset when length is unset", func(t *testing.T) {
		r, _, err := resolveRulesetForSave(0, ruleset.PresetAlnumSymbols, []rulesetConstraint{
			{kind: "ALC", iterations: 2, charset: ruleset.PresetUpper},
			{kind: "ALC", iterations: 4, charset: ruleset.PresetAlpha},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Length != 4 || ruleset.DisplayCharset(r.Charset) != "Alphanumeric + symbols" {
			t.Fatalf("got length=%d charset=%q, want 4 and Alphanumeric + symbols", r.Length, ruleset.DisplayCharset(r.Charset))
		}
	})

	t.Run("rejects missing charset when only at-most constraint exists", func(t *testing.T) {
		_, focus, err := resolveRulesetForSave(0, "", []rulesetConstraint{
			{kind: "AMC", iterations: 2, charset: ruleset.PresetSymbols},
		})
		if err == nil || focus != "charset" {
			t.Fatalf("expected charset error and focus, got focus=%q err=%v", focus, err)
		}
	})

	t.Run("rejects missing length when charset is set with no at-least constraint", func(t *testing.T) {
		_, focus, err := resolveRulesetForSave(0, ruleset.PresetAlnum, []rulesetConstraint{
			{kind: "AMC", iterations: 2, charset: ruleset.PresetNumeric},
		})
		if err == nil || focus != "length" {
			t.Fatalf("expected length error and focus, got focus=%q err=%v", focus, err)
		}
	})

	t.Run("rejects explicit length too short for constraints", func(t *testing.T) {
		_, _, err := resolveRulesetForSave(5, "", []rulesetConstraint{
			{kind: "ALC", iterations: 3, charset: ruleset.PresetNumeric},
			{kind: "ALC", iterations: 4, charset: ruleset.PresetAlpha},
		})
		if err == nil || !strings.Contains(err.Error(), "7") {
			t.Fatalf("expected length mismatch mentioning 7, got %v", err)
		}
	})

	opts := buildRulesetSelectOptions(nil, true)
	if len(opts) != 2 || opts[0].Key != "None" || opts[1].Key != "Create new ruleset" || opts[1].Value != createNewRulesetValue {
		t.Fatalf("unexpected ruleset select options: %+v", opts)
	}
}
