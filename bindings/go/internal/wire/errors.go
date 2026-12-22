package wire

import "fmt"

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

// parseError reads an error object a server sent. A newer server may use codes
// this version does not know.
func parseError(value any) (*Error, error) {
	var root fields
	f := root.open(value, "code", "message", "hint")
	out := &Error{Code: f.str("code"), Message: f.str("message")}
	if f.has("hint") {
		out.Hint = f.str("hint")
	}
	if _, known := defaults[out.Code]; !known {
		out.Code = CodeUnknown
	}
	if out.Hint == "" {
		out.Hint = defaults[out.Code].hint
	}
	return out, f.err
}
