package prompt

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Styles of the text, as SGR sequences of the terminal.
const (
	bold  = "1"
	dim   = "2"
	red   = "31"
	green = "32"
	cyan  = "36"
)

// paint gives text a style when the output takes colors.
func (s *session) paint(style, text string) string {
	if !s.color || style == "" || text == "" {
		return text
	}
	return "\x1b[" + style + "m" + text + "\x1b[0m"
}

// frame is what a prompt shows: lines and the place of the cursor.
type frame struct {
	lines      []string
	cursorLine int // -1: the cursor stays at the end of the last line
	cursorCol  int // the column of the cursor in lines[cursorLine], counted in characters
}

// draw replaces the frame that the prompt drew last with f. It moves the cursor to the top
// of the last frame, clears the screen below, writes f and then moves the cursor to its
// place. Lines longer than the width wrap, and draw counts the rows they take.
func (s *session) draw(f frame) {
	var b strings.Builder
	if s.up > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", s.up)
	}
	b.WriteString("\r\x1b[J")
	rows := make([]int, len(f.lines))
	last := -1
	for i, l := range f.lines {
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString(l)
		rows[i] = s.rows(l)
		last += rows[i]
	}
	s.up = last
	if f.cursorLine >= 0 {
		row := f.cursorCol / s.width
		for _, n := range rows[:f.cursorLine] {
			row += n
		}
		if d := last - row; d > 0 {
			fmt.Fprintf(&b, "\x1b[%dA", d)
		}
		b.WriteString("\r")
		if col := f.cursorCol % s.width; col > 0 {
			fmt.Fprintf(&b, "\x1b[%dC", col)
		}
		s.up = row
	}
	_, _ = io.WriteString(s.out, b.String())
}

// rows returns the number of rows of the terminal that line takes.
func (s *session) rows(line string) int {
	n := visible(line)
	if n == 0 {
		return 1
	}
	return (n + s.width - 1) / s.width
}

// visible returns the number of characters of line without the style sequences.
func visible(line string) int {
	n := 0
	for i := 0; i < len(line); {
		if line[i] == 0x1b && i+1 < len(line) && line[i+1] == '[' {
			i += 2
			for i < len(line) && (line[i] < 0x40 || line[i] > 0x7e) {
				i++
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(line[i:])
		i += size
		n++
	}
	return n
}

// part is a piece of text of one row with its style.
type part struct{ text, style string }

// row joins parts into one row of at most width-1 characters, so that the row never wraps.
// It cuts the text of the parts, not their styles.
func (s *session) row(parts ...part) string {
	left := s.width - 1
	var b strings.Builder
	for _, p := range parts {
		if left <= 0 {
			break
		}
		t := p.text
		if n := utf8.RuneCountInString(t); n > left {
			t = string([]rune(t)[:left])
		}
		left -= utf8.RuneCountInString(t)
		b.WriteString(s.paint(p.style, t))
	}
	return b.String()
}
