package wire

import (
	"strings"
	"testing"
)

func TestTheTextOfAServerErrorIsCutAndPrintable(t *testing.T) {
	long := strings.Repeat("a", maxText-1) + "\u00e9"
	err, failure := parseError(Object{"code": "policy_denied", "message": "a\x1b[2J\u202eb", "hint": long})
	if failure != nil {
		t.Fatal(failure)
	}
	if err.Message != "a [2J b" || err.Hint != long[:maxText-1] {
		t.Errorf("got %q and a hint of %d bytes", err.Message, len(err.Hint))
	}
}
