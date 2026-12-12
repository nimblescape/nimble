package prompt

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// List is a list of options for Select and MultiSelect.
type List struct {
	Message string
	Options []string
	// Notes, when not empty, has one note for each option. A note stands in a column after
	// the options, and the filter matches it as well.
	Notes []string
	// Default is the option under the cursor at the start (Select, the first entry), or the
	// options that are checked at the start (MultiSelect).
	Default []int
	// Min is the number of options that MultiSelect needs checked for an answer.
	Min int
	// PageSize is the number of options on the screen at one time. The default is 20. The
	// prompt shows fewer when the terminal is not high enough.
	PageSize int
}

func (l List) check() error {
	if len(l.Options) == 0 {
		return errors.New("prompt: the list has no options")
	}
	if len(l.Notes) != 0 && len(l.Notes) != len(l.Options) {
		return fmt.Errorf("prompt: the list has %d options and %d notes", len(l.Options), len(l.Notes))
	}
	for _, i := range l.Default {
		if i < 0 || i >= len(l.Options) {
			return fmt.Errorf("prompt: the default %d is not an option of the list", i)
		}
	}
	if l.Min > len(l.Options) {
		return fmt.Errorf("prompt: the list needs %d checked options and has %d", l.Min, len(l.Options))
	}
	return nil
}

// Select asks for one option of the list and returns its index.
func (t *Terminal) Select(l List) (int, error) {
	r, err := t.list(l, false)
	if err != nil {
		return 0, err
	}
	return r[0], nil
}

// MultiSelect asks for options of the list and returns the indexes of the checked options,
// in the order of the list. It asks again while fewer than Min options are checked.
func (t *Terminal) MultiSelect(l List) ([]int, error) { return t.list(l, true) }

// listState is the state of one list prompt.
type listState struct {
	List
	multi   bool
	filter  []rune
	shown   []int // the indexes of the options that match the filter
	cursor  int   // an index into shown
	top     int   // the index into shown of the first row of the page
	checked []bool
	problem string
}

func (t *Terminal) list(l List, multi bool) ([]int, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.close()
	s.hideCursor()
	st := &listState{List: l, multi: multi, checked: make([]bool, len(l.Options))}
	for _, i := range l.Default {
		st.checked[i] = multi
	}
	st.refilter()
	if len(l.Default) > 0 {
		st.cursor = slices.Index(st.shown, l.Default[0])
	}
	page := s.pageSize(l.PageSize)
	for {
		st.scroll(page)
		s.drawList(st, page)
		k, err := s.keys.next()
		if err != nil {
			return nil, err
		}
		st.problem = ""
		switch k.kind {
		case keyCancel:
			return nil, s.cancel(l.Message)
		case keyEnter:
			if r, ok := st.answer(); ok {
				labels := make([]string, len(r))
				for i, o := range r {
					labels[i] = clean(l.Options[o])
				}
				s.finish(l.Message, strings.Join(labels, ", "))
				return r, nil
			}
		default:
			st.apply(k, page)
		}
	}
}

// answer returns the answer of the list, or false with a problem to show.
func (st *listState) answer() ([]int, bool) {
	if !st.multi {
		if len(st.shown) == 0 {
			st.problem = "no option matches the filter"
			return nil, false
		}
		return []int{st.shown[st.cursor]}, true
	}
	r := []int{}
	for i, c := range st.checked {
		if c {
			r = append(r, i)
		}
	}
	if len(r) < st.Min {
		st.problem = "check at least " + strconv.Itoa(st.Min) + " option"
		if st.Min > 1 {
			st.problem += "s"
		}
		return nil, false
	}
	return r, true
}

// apply changes the state for one key.
func (st *listState) apply(k key, page int) {
	n := len(st.shown)
	switch k.kind {
	case keyUp:
		if n > 0 {
			st.cursor = (st.cursor - 1 + n) % n
		}
	case keyDown:
		if n > 0 {
			st.cursor = (st.cursor + 1) % n
		}
	case keyPageUp:
		st.cursor = max(st.cursor-page, 0)
	case keyPageDown:
		st.cursor = max(min(st.cursor+page, n-1), 0)
	case keyHome:
		st.cursor = 0
	case keyEnd:
		st.cursor = max(n-1, 0)
	case keyRight, keyLeft:
		if st.multi {
			for _, i := range st.shown {
				st.checked[i] = k.kind == keyRight
			}
		}
	case keyRune:
		if st.multi && k.r == ' ' {
			if n > 0 {
				i := st.shown[st.cursor]
				st.checked[i] = !st.checked[i]
			}
			return
		}
		st.filter = append(st.filter, k.r)
		st.refilter()
	case keyBackspace:
		if len(st.filter) > 0 {
			st.filter = st.filter[:len(st.filter)-1]
			st.refilter()
		}
	case keyClear:
		st.filter = st.filter[:0]
		st.refilter()
	}
}

// refilter finds the options that match the filter. The cursor stays on its option when
// that option still matches, and goes to the first match otherwise.
func (st *listState) refilter() {
	at := -1
	if st.cursor < len(st.shown) {
		at = st.shown[st.cursor]
	}
	f := strings.ToLower(string(st.filter))
	st.shown = st.shown[:0]
	for i, o := range st.Options {
		if strings.Contains(strings.ToLower(o), f) || (len(st.Notes) > 0 && strings.Contains(strings.ToLower(st.Notes[i]), f)) {
			st.shown = append(st.shown, i)
		}
	}
	st.cursor = max(slices.Index(st.shown, at), 0)
}

// scroll moves the page so that it shows the cursor.
func (st *listState) scroll(page int) {
	if st.cursor < st.top {
		st.top = st.cursor
	}
	if st.cursor >= st.top+page {
		st.top = st.cursor - page + 1
	}
	st.top = max(min(st.top, len(st.shown)-page), 0)
}

// pageSize returns the number of option rows: the size of the list, but no more rows than
// the terminal has for them below the question and above the two lines at the end.
func (s *session) pageSize(size int) int {
	if size <= 0 {
		size = 20
	}
	if s.height > 4 {
		size = min(size, s.height-3)
	}
	return size
}

// drawList draws the question with the filter or a hint, one page of options, the place of
// the page in the list and the problem of the last answer.
func (s *session) drawList(st *listState, page int) {
	head := s.question(st.Message) + " "
	switch {
	case len(st.filter) > 0:
		head += s.paint(cyan, clean(string(st.filter)))
	case st.multi:
		head += s.paint(dim, "[Space checks, Right all, Left none, type to filter, Enter answers]")
	default:
		head += s.paint(dim, "[type to filter, Enter answers]")
	}
	lines := []string{head}
	width := 0
	for _, o := range st.Options {
		width = max(width, utf8.RuneCountInString(o))
	}
	end := min(st.top+page, len(st.shown))
	for at := st.top; at < end; at++ {
		i := st.shown[at]
		parts := []part{{"  ", ""}}
		if at == st.cursor {
			parts[0] = part{"> ", cyan}
		}
		if st.multi {
			parts = append(parts, part{"[ ] ", ""})
			if st.checked[i] {
				parts[len(parts)-1] = part{"[x] ", green}
			}
		}
		label := clean(st.Options[i])
		style := ""
		if at == st.cursor {
			style = cyan
		}
		parts = append(parts, part{label, style})
		if len(st.Notes) > 0 && st.Notes[i] != "" {
			pad := strings.Repeat(" ", width-utf8.RuneCountInString(label)+2)
			parts = append(parts, part{pad, ""}, part{clean(st.Notes[i]), dim})
		}
		lines = append(lines, s.row(parts...))
	}
	if len(st.shown) == 0 {
		lines = append(lines, s.row(part{"  no option matches the filter", dim}))
	}
	if len(st.shown) > page {
		lines = append(lines, s.row(part{fmt.Sprintf("  %d to %d of %d", st.top+1, end, len(st.shown)), dim}))
	}
	if st.problem != "" {
		lines = append(lines, s.row(part{"✗ " + st.problem, red}))
	}
	s.draw(frame{lines: lines, cursorLine: -1})
}
