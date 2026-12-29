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
	for _, c := range []struct{ file, content, code string }{
		{stateFile, `{"version":0}`, wire.CodeStateOld},
		{stateFile, `{"version":2}`, wire.CodeStateCorrupt},
		{stateFile, `{`, wire.CodeStateCorrupt},
		{stateFile, `{}`, wire.CodeStateCorrupt},
		{stateFile, `{"version":1,"node_id":"x"}`, wire.CodeStateCorrupt},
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

func TestLockStateRoundTripAndValidation(t *testing.T) {
	dir := open(t, t.TempDir())
	if has, err := dir.HasLock(); err != nil || has {
		t.Fatalf("empty dir HasLock = (%v, %v)", has, err)
	}
	s := sample()
	s.LockRequired = true
	if err := dir.Save(s); err != nil {
		t.Fatal(err)
	}
	loadedState, err := dir.Load()
	if err != nil || !loadedState.LockRequired {
		t.Fatalf("Load locked state = (%+v, %v)", loadedState, err)
	}

	lockState := &LockState{
		Required:      true,
		PolicyVersion: 3,
		PolicySHA256:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		RevokedGrants: []wire.GrantID{{1}, {2}},
		RevokedNodes:  []wire.NodeID{{1}, {2}},
		RevokedBefore: 1700000000,
		NetworkKey:    wire.NodeID{9},
		Grant:         "grant-b64",
		Member:        "member-b64",
	}
	if err := dir.SaveLock(lockState); err != nil {
		t.Fatal(err)
	}
	if has, err := dir.HasLock(); err != nil || !has {
		t.Fatalf("HasLock after save = (%v, %v)", has, err)
	}
	got, err := dir.LoadLock()
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyVersion != 3 || got.PolicySHA256 != lockState.PolicySHA256 ||
		got.NetworkKey != lockState.NetworkKey || got.RevokedBefore != 1700000000 ||
		len(got.RevokedGrants) != 2 || len(got.RevokedNodes) != 2 ||
		got.Grant != "grant-b64" || got.Member != "member-b64" {
		t.Fatalf("unexpected LockState: %+v", got)
	}

	// Corrupt lock.json files must fail with CodeStateCorrupt.
	nk := wire.NodeID{9}.String()
	for _, bad := range []string{
		`{}`,
		`{"required":false,"policy_version":1,"policy_sha256":"","revoked_grants":[],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":0,"policy_sha256":"","revoked_grants":[],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"not-hex","revoked_grants":[],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		// Missing required revocation / policy fields.
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[],"revoked_nodes":[],"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"revoked_grants":[],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		// Invalid grant ID length (short, long, out-of-range byte, null entries).
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[[1,2,3]],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[[256,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[[null,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
		`{"required":true,"policy_version":1,"policy_sha256":"","revoked_grants":[null],"revoked_nodes":[],"revoked_before":0,"network_key":"` + nk + `","grant":"a","member":"b"}`,
	} {
		badDir := open(t, t.TempDir())
		if err := os.WriteFile(filepath.Join(badDir.path, lockStateFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := badDir.LoadLock(); code(err) != wire.CodeStateCorrupt {
			t.Errorf("bad lock.json %s: got %v, want %s", bad, err, wire.CodeStateCorrupt)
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
