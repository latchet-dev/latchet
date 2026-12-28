package statedir

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func code(err error) string {
	var problem *wire.Error
	if errors.As(err, &problem) {
		return problem.Code
	}
	return ""
}

func open(t *testing.T, path string) *Dir {
	t.Helper()
	dir, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)
	return dir
}

func sample() *State {
	key := wire.NodeID{1}.String()
	return &State{NodeID: key, Name: "web", Control: "a.example.com:443", ControlFallbacks: []string{"b.example.com:443"},
		ControlPrimary: "b.example.com:443", ServerKey: key,
		Network: StateNetwork{ID: wire.NetworkID{2}.String(), Suffix: "latchet.internal"}}
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep", "state")
	dir := open(t, path)
	if state, err := dir.Load(); state != nil || err != nil {
		t.Fatal(state, err)
	}
	first, err := dir.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Save(sample()); err != nil {
		t.Fatal(err)
	}
	next := &NextKey{Key: wire.NodeID{3}, At: 7}
	if err := dir.SaveNextKey(next); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); code(err) != wire.CodeAlreadyRunning {
		t.Fatalf("a second node got %v", err)
	}
	dir.Close()

	dir = open(t, path)
	second, err := dir.Identity()
	if err != nil || !first.Equal(second) {
		t.Fatal("the identity changed", err)
	}
	state, err := dir.Load()
	if err != nil {
		t.Fatal(err)
	}
	if primary, _ := state.Primary(); primary.Host != "b.example.com" {
		t.Fatalf("the primary is %v", primary)
	}
	if loaded, err := dir.LoadNextKey(); err != nil || *loaded != *next {
		t.Fatal(loaded, err)
	}
	if err := dir.Clear(); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(path)
	if len(left) != 1 || left[0].Name() != processLock {
		t.Fatalf("files are left: %v", left)
	}
}

func TestRefusedFiles(t *testing.T) {
	key := wire.NodeID{1}.String()
	for _, c := range []struct{ file, content, code string }{
		{stateFile, `{"version":0}`, wire.CodeStateOld},
		{stateFile, `{"version":2}`, wire.CodeStateCorrupt},
		{stateFile, `{`, wire.CodeStateCorrupt},
		{stateFile, `{}`, wire.CodeStateCorrupt},
		{stateFile, `{"version":1,"node_id":"x"}`, wire.CodeStateCorrupt},
		{stateFile, `{"version":1,"node_id":"` + key + `","lock_required":true}`, wire.CodeUnsupported},
		{lockStateFile, `{}`, wire.CodeUnsupported},
	} {
		dir := open(t, t.TempDir())
		if err := os.WriteFile(filepath.Join(dir.path, c.file), []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := dir.Load(); code(err) != c.code {
			t.Errorf("%s %s: %v", c.file, c.content, err)
		}
	}
}

func TestNodeKeyChecks(t *testing.T) {
	dir := open(t, t.TempDir())
	path := filepath.Join(dir.path, keyFile)
	if err := os.WriteFile(path, make([]byte, 31), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Identity(); code(err) != wire.CodeStateCorrupt {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Identity(); code(err) != wire.CodePermissionDenied {
		t.Fatal(err)
	}
}
