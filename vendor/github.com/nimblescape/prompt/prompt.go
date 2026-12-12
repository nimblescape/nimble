// Package prompt asks a person questions on a terminal: a line of text, a secret, a yes or
// no answer, one option of a list, or several options of a list.
//
// The prompts draw on the error output by default, so that the standard output of a program
// keeps only its results. While a prompt reads, it switches the terminal into raw mode. It
// draws colors only when the output is a terminal and the environment variable NO_COLOR is
// not set.
//
// Keys of every prompt:
//   - Enter answers.
//   - Esc, Ctrl+C and Ctrl+D cancel. The end of the input cancels as well. A cancelled
//     prompt returns ErrCancelled and never takes its default.
//
// Keys of a line (Input, Secret, Confirm):
//   - Left, Right, Home, End, Ctrl+A and Ctrl+E move the cursor.
//   - Backspace and Delete remove one character. Ctrl+U clears the line.
//
// Keys of a list (Select, MultiSelect):
//   - Up and Down move to the previous and to the next option. They wrap at the ends.
//   - Page Up, Page Down, Home and End move by one page or to the first or the last option.
//   - Typed text filters the options by their label and by their note, without regard to
//     case. Backspace removes the last character of the filter, and Ctrl+U clears it.
//   - In MultiSelect, Space checks or unchecks the option under the cursor, Right checks
//     all shown options, and Left unchecks all shown options.
//
// A Terminal is not safe for concurrent use. The package functions use one Terminal, Std.
package prompt

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// ErrCancelled is returned when the person leaves a prompt with Esc, Ctrl+C or Ctrl+D, or
// when the input ends before an answer.
var ErrCancelled = errors.New("prompt cancelled")

// ErrNoTerminal is returned when the input is a file that is not a terminal. A program then
// takes its values from arguments or reads lines itself.
var ErrNoTerminal = errors.New("prompt: the input is not a terminal")

// Terminal is where a prompt reads its keys and draws its lines.
//
// When In is an *os.File, it must be a terminal, and the prompt switches it into raw mode
// while it reads. When Out is an *os.File and a terminal, the prompt takes its width and
// height and draws colors. Any other reader and writer work as well, for example in tests:
// the prompt then reads the bytes as keys and draws for a width of 80 columns.
//
// Do not change In after the first prompt: the Terminal keeps the bytes that it read after
// an answer for the next prompt.
type Terminal struct {
	In  io.Reader
	Out io.Writer

	keys *keyReader
}

var std = &Terminal{In: os.Stdin, Out: os.Stderr}

// Std returns the Terminal of the package functions: the standard input and the error
// output.
func Std() *Terminal { return std }

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// Input asks for one line of text on Std. See Terminal.Input.
func Input(message, def string, validate func(string) error) (string, error) {
	return std.Input(message, def, validate)
}

// Secret asks for a value that the screen does not show, on Std. See Terminal.Secret.
func Secret(message string, validate func(string) error) (string, error) {
	return std.Secret(message, validate)
}

// Confirm asks a yes or no question on Std. See Terminal.Confirm.
func Confirm(message string, def bool) (bool, error) { return std.Confirm(message, def) }

// Select asks for one option of a list on Std. See Terminal.Select.
func Select(l List) (int, error) { return std.Select(l) }

// MultiSelect asks for several options of a list on Std. See Terminal.MultiSelect.
func MultiSelect(l List) ([]int, error) { return std.MultiSelect(l) }

// session is one prompt on a terminal: the keys, the screen and the raw mode.
type session struct {
	keys    *keyReader
	out     io.Writer
	color   bool
	tty     bool
	width   int
	height  int
	up      int // rows from the top of the drawn frame to the row of the cursor
	hidden  bool
	restore func()
}

func (t *Terminal) open() (*session, error) {
	if t.keys == nil {
		t.keys = &keyReader{in: t.In}
	}
	s := &session{keys: t.keys, out: t.Out, width: 80}
	if f, ok := t.In.(*os.File); ok {
		fd := int(f.Fd())
		if !term.IsTerminal(fd) {
			return nil, ErrNoTerminal
		}
		state, err := term.MakeRaw(fd)
		if err != nil {
			return nil, fmt.Errorf("prompt: switch the terminal into raw mode: %w", err)
		}
		s.restore = func() { _ = term.Restore(fd, state) }
	}
	if f, ok := t.Out.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		s.tty = true
		s.color = os.Getenv("NO_COLOR") == ""
		if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 1 {
			s.width, s.height = w, h
		}
	}
	return s, nil
}

// close shows the cursor again and gives the terminal its mode back.
func (s *session) close() {
	if s.hidden {
		_, _ = io.WriteString(s.out, "\x1b[?25h")
	}
	if s.restore != nil {
		s.restore()
	}
}

// hideCursor hides the cursor of the terminal until close. Lists show their own marker.
func (s *session) hideCursor() {
	if s.tty && !s.hidden {
		_, _ = io.WriteString(s.out, "\x1b[?25l")
		s.hidden = true
	}
}

// finish replaces the frame with one line that shows the answer and ends that line.
func (s *session) finish(message, answer string) {
	line := s.question(message)
	if answer != "" {
		line += " " + s.paint(cyan, answer)
	}
	s.draw(frame{lines: []string{line}, cursorLine: -1})
	_, _ = io.WriteString(s.out, "\r\n")
	s.up = 0
}

// cancel replaces the frame with the question and the mark that it was cancelled.
func (s *session) cancel(message string) error {
	s.draw(frame{lines: []string{s.question(message) + " " + s.paint(dim, "(cancelled)")}, cursorLine: -1})
	_, _ = io.WriteString(s.out, "\r\n")
	s.up = 0
	return ErrCancelled
}

// question is the first part of every prompt: a mark and the message.
func (s *session) question(message string) string {
	return s.paint(green, "?") + " " + s.paint(bold, clean(message))
}

// clean replaces each control character with a question mark, so that a message or an
// option cannot move the cursor or change the terminal.
func clean(v string) string {
	return strings.Map(func(r rune) rune {
		if isControl(r) {
			return '?'
		}
		return r
	}, v)
}
