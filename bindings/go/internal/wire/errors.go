package wire

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Error is the error object of the protocol: a stable code, what happened and
// what to do about it.
type Error struct {
	Code    string
	Message string
	Hint    string
}

// Error implements error.
func (e *Error) Error() string { return e.Message + " (" + e.Code + "): " + e.Hint }

// NewError returns an error with the default message and hint of its code.
func NewError(code string) *Error {
	text := defaults[code]
	return &Error{Code: code, Message: text.message, Hint: text.hint}
}

// Errorf returns an error with its own message and the default hint.
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Hint: defaults[code].hint}
}

// WithHint replaces the hint.
func (e *Error) WithHint(hint string) *Error {
	e.Hint = hint
	return e
}

// maxText is the longest text kept of an error a server sent, in bytes.
const maxText = 4096

// shortText cuts a text a server chose. It is printed to terminals, which obey
// control characters, so a space takes the place of each, and of those that
// reverse the order of what follows.
func shortText(text string) string {
	if len(text) > maxText {
		end := maxText
		for !utf8.RuneStart(text[end]) {
			end--
		}
		text = text[:end]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, text)
}

// parseError reads an error object a server sent. A newer server may use codes
// this version does not know.
func parseError(value any) (*Error, error) {
	var root fields
	f := root.open(value, "code", "message", "hint")
	out := &Error{Code: f.str("code"), Message: shortText(f.str("message"))}
	if f.has("hint") {
		out.Hint = shortText(f.str("hint"))
	}
	if _, known := defaults[out.Code]; !known {
		out.Code = CodeUnknown
	}
	if out.Hint == "" {
		out.Hint = defaults[out.Code].hint
	}
	return out, f.err
}
