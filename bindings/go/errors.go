package latchet

import (
	"errors"
	"fmt"
)

// ErrClosed is returned when an operation is attempted on a node or listener
// that has been closed.
var ErrClosed = errors.New("latchet: closed")

// Status codes of the C ABI, which both implementations mirror on the Error a call
// returns.
const (
	statusOK              int32 = 0
	statusError           int32 = 1
	statusInvalidArgument int32 = 2
	statusTimeout         int32 = 3
	statusUnsupported     int32 = 4
)

// Error is a failure from the node or the network.
//
// It carries the stable protocol error code, one sentence about what happened
// and one sentence about what to do next. Code is the value to branch on; the
// message and hint are for people.
type Error struct {
	// Status is the raw status code of the C ABI.
	Status int
	// Code is the protocol error code, for example "policy_denied".
	Code string
	// Message says what happened.
	Message string
	// Hint says what to do about it.
	Hint string
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Hint == "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Hint)
}

// Timeout reports whether the operation ran past its deadline, so callers that
// treat timeouts as retryable can use net.Error.
func (e *Error) Timeout() bool { return e.Code == "timeout" }

// Temporary reports whether retrying the same operation may succeed.
//
// A timeout, a rate limit and an unreachable peer are retryable; a policy
// denial is not.
func (e *Error) Temporary() bool {
	switch e.Code {
	case "timeout", "rate_limited", "peer_unreachable", "relay_unavailable", "control_unavailable", "network":
		return true
	default:
		return false
	}
}

// CodeIs reports whether the failure carries the given protocol error code.
func (e *Error) CodeIs(code string) bool { return e.Code == code }
