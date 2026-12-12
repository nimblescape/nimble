package prompt

import (
	"errors"
	"slices"
	"strings"
)

// Input asks for one line of text. def is the text at the start, and the person can edit
// it. The answer has no spaces at its start and at its end. When validate is not nil, the
// prompt shows its error and asks again until validate accepts the answer.
func (t *Terminal) Input(message, def string, validate func(string) error) (string, error) {
	return t.line(lineSpec{
		message: message,
		def:     def,
		accept: func(text string) (string, error) {
			v := strings.TrimSpace(text)
			if validate != nil {
				if err := validate(v); err != nil {
					return "", err
				}
			}
			return v, nil
		},
		shown: func(v string) string { return v },
	})
}

// Secret asks for a value that the screen shows only as one * for each character, such as
// a token. The answer is the text as typed or pasted. When validate is not nil, the prompt
// shows its error and asks again until validate accepts the answer. The line that stays on
// the screen after the answer does not show the answer.
func (t *Terminal) Secret(message string, validate func(string) error) (string, error) {
	return t.line(lineSpec{
		message: message,
		mask:    true,
		accept: func(text string) (string, error) {
			if validate != nil {
				if err := validate(text); err != nil {
					return "", err
				}
			}
			return text, nil
		},
		shown: func(string) string { return "" },
	})
}

// errYesNo is the error of an answer to Confirm that is not yes or no.
var errYesNo = errors.New("answer y for yes or n for no")

// Confirm asks a yes or no question. The person types y or n, or yes or no, and Enter. The
// German answers j, ja and nein count as well. Enter alone gives def.
func (t *Terminal) Confirm(message string, def bool) (bool, error) {
	hint := "(y/N)"
	if def {
		hint = "(Y/n)"
	}
	answer := def
	_, err := t.line(lineSpec{
		message: message,
		hint:    hint,
		accept: func(text string) (string, error) {
			switch strings.ToLower(strings.TrimSpace(text)) {
			case "":
				answer = def
			case "y", "yes", "j", "ja":
				answer = true
			case "n", "no", "nein":
				answer = false
			default:
				return "", errYesNo
			}
			return "", nil
		},
		shown: func(string) string {
			if answer {
				return "Yes"
			}
			return "No"
		},
	})
	return answer && err == nil, err
}

// lineSpec describes one prompt for a line.
type lineSpec struct {
	message string
	hint    string
	def     string
	mask    bool
	accept  func(text string) (string, error) // the answer, or the error to show
	shown   func(answer string) string        // the answer on the line that stays
}

func (t *Terminal) line(spec lineSpec) (string, error) {
	s, err := t.open()
	if err != nil {
		return "", err
	}
	defer s.close()
	text := []rune(clean(spec.def))
	pos := len(text)
	problem := ""
	for {
		s.drawLine(spec, text, pos, problem)
		k, err := s.keys.next()
		if err != nil {
			return "", err
		}
		problem = ""
		switch k.kind {
		case keyCancel:
			return "", s.cancel(spec.message)
		case keyEnter:
			v, err := spec.accept(string(text))
			if err != nil {
				problem = err.Error()
				continue
			}
			s.finish(spec.message, clean(spec.shown(v)))
			return v, nil
		case keyRune:
			text = slices.Insert(text, pos, k.r)
			pos++
		case keyBackspace:
			if pos > 0 {
				text = slices.Delete(text, pos-1, pos)
				pos--
			}
		case keyDelete:
			if pos < len(text) {
				text = slices.Delete(text, pos, pos+1)
			}
		case keyClear:
			text, pos = text[:0], 0
		case keyLeft:
			pos = max(pos-1, 0)
		case keyRight:
			pos = min(pos+1, len(text))
		case keyHome:
			pos = 0
		case keyEnd:
			pos = len(text)
		}
	}
}

// drawLine draws the question with the text and, below it, the error of the last answer.
// The line ends with one space, so that the cursor after the last character always stands
// on a row of the line.
func (s *session) drawLine(spec lineSpec, text []rune, pos int, problem string) {
	head := s.question(spec.message) + " "
	if spec.hint != "" {
		head += s.paint(dim, spec.hint) + " "
	}
	shown := string(text)
	if spec.mask {
		shown = strings.Repeat("*", len(text))
	}
	f := frame{lines: []string{head + shown + " "}, cursorLine: 0, cursorCol: visible(head) + pos}
	if problem != "" {
		f.lines = append(f.lines, s.paint(red, "✗ "+clean(problem)))
	}
	s.draw(f)
}
