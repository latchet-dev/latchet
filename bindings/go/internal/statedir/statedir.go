// Package statedir keeps what a node remembers between runs. The files have
// the same names and formats as those of the native node, so one directory
// works with either implementation.
package statedir

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"latchet.dev/latchet/internal/wire"
)

const (
	keyFile        = "node.key"
	stateFile      = "state.json"
	nextKeyFile    = "server-key-next.json"
	lockStateFile  = "lock.json"
	processLock    = "sdk.lock"
	processFile    = "sdk.pid"
	stateVersion   = 1
	maxStateBytes  = 64 * 1024
	maxNextKey     = 512
	maxLockBytes   = 1 << 20
	privateFile    = 0o600
	privateDir     = 0o700
	othersMayRead  = 0o077
	temporaryAdded = ".tmp"
)

const maxFormerServerKeys = 8

// Files the native node or its daemon may leave in the same directory. They
// belong to the registration and go away with it.
var registrationFiles = []string{
	keyFile, nextKeyFile, "node-config.json", "local-names.txt", "published.json", "proxy.json",
	lockStateFile, "cross-org-state.json", processFile, stateFile,
}

// State is what the node learned when it joined.
type State struct {
	Version          uint32   `json:"version"`
	NodeID           string   `json:"node_id"`
	Name             string   `json:"name"`
	Control          string   `json:"control"`
	ControlFallbacks []string `json:"control_fallbacks,omitempty"`
	ControlPrimary   string   `json:"control_primary,omitempty"`
	ServerKey        string   `json:"server_key"`

	// FormerServerKeys are the keys this registration replaced. A join key
	// naming one of them is for this server; none of them is trusted again.
	FormerServerKeys []string `json:"former_server_keys,omitempty"`

	Network      StateNetwork `json:"network"`
	LockRequired bool         `json:"lock_required,omitempty"`
}

// StateNetwork names the network the node belongs to.
type StateNetwork struct {
	ID     string `json:"id"`
	Suffix string `json:"suffix"`
}

// LockState is the persisted network lock state, using the exact JSON schema of
// Rust's LockStateFile so a directory works across CGo and pure-Go builds.
type LockState struct {
	Required      bool
	PolicyVersion uint64
	PolicySHA256  string
	RevokedGrants []wire.GrantID
	RevokedNodes  []wire.NodeID
	RevokedBefore uint64
	NetworkKey    wire.NodeID
	Grant         string
	Member        string
}

type strictGrantID wire.GrantID

func (g *strictGrantID) UnmarshalJSON(data []byte) error {
	var raw []*int
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw) != wire.GrantIDLen {
		return fmt.Errorf("grant id length %d != %d", len(raw), wire.GrantIDLen)
	}
	for i, v := range raw {
		if v == nil {
			return fmt.Errorf("grant id byte %d is null", i)
		}
		if *v < 0 || *v > 255 {
			return fmt.Errorf("grant id byte out of range: %d", *v)
		}
		g[i] = byte(*v)
	}
	return nil
}

type lockStateInput struct {
	Required      *bool            `json:"required"`
	PolicyVersion *uint64          `json:"policy_version"`
	PolicySHA256  *string          `json:"policy_sha256"`
	RevokedGrants *[]strictGrantID `json:"revoked_grants"`
	RevokedNodes  *[]string        `json:"revoked_nodes"`
	RevokedBefore *uint64          `json:"revoked_before"`
	NetworkKey    *string          `json:"network_key"`
	Grant         *string          `json:"grant"`
	Member        *string          `json:"member"`
}

type lockStateRecord struct {
	Required      bool           `json:"required"`
	PolicyVersion uint64         `json:"policy_version"`
	PolicySHA256  string         `json:"policy_sha256"`
	RevokedGrants []wire.GrantID `json:"revoked_grants"`
	RevokedNodes  []string       `json:"revoked_nodes"`
	RevokedBefore uint64         `json:"revoked_before"`
	NetworkKey    string         `json:"network_key,omitempty"`
	Grant         string         `json:"grant,omitempty"`
	Member        string         `json:"member,omitempty"`
}

// NextKey is an announced server key that is not in use yet.
type NextKey struct {
	Key wire.NodeID
	At  uint64
}

// Dir is one state directory, or nothing at all for an ephemeral node: every
// method then succeeds without touching the disk.
type Dir struct {
	path string
	lock *os.File
}

// Memory returns the state of an ephemeral node.
func Memory() *Dir { return &Dir{} }

// Peek returns the saved registration of a directory without locking it or
// creating anything, or nil when there is none.
func Peek(path string) (*State, error) { return (&Dir{path: path}).Load() }

// Open locks a state directory for this process and creates it when needed.
func Open(path string) (*Dir, error) {
	if err := createPrivateDir(path); err != nil {
		return nil, ioError("create the state directory", path, err)
	}
	name := filepath.Join(path, processLock)
	file, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o666)
	if err != nil {
		return nil, ioError("open", name, err)
	}
	taken, err := tryLock(file)
	if err != nil || !taken {
		file.Close()
		if err != nil {
			return nil, ioError("lock", name, err)
		}
		return nil, wire.Errorf(wire.CodeAlreadyRunning, "Another node is using this state directory.").
			WithHint("Stop that node or choose a different state directory.")
	}
	d := &Dir{path: path, lock: file}
	_ = d.write(processFile, []byte(fmt.Sprintf("{\"pid\":%d}\n", os.Getpid())))
	return d, nil
}

// Close lets another node use the directory.
func (d *Dir) Close() {
	if d.lock != nil {
		d.lock.Close()
		d.lock = nil
	}
}

// Load returns the saved registration, or nil when there is none.
func (d *Dir) Load() (*State, error) {
	if d.path == "" {
		return nil, nil
	}
	data, err := d.read(stateFile, "state", maxStateBytes)
	if data == nil || err != nil {
		return nil, err
	}
	name := filepath.Join(d.path, stateFile)
	corrupt := func(reason any) error {
		return wire.Errorf(wire.CodeStateCorrupt, "The state file %s could not be parsed: %v.", name, reason)
	}
	// The version is read first: a file from an older release is not damaged,
	// it has a layout this release no longer reads.
	var layout struct {
		Version *uint64 `json:"version"`
	}
	if err := json.Unmarshal(data, &layout); err != nil {
		return nil, corrupt(err)
	}
	switch {
	case layout.Version == nil:
		return nil, corrupt("the version is missing")
	case *layout.Version < stateVersion:
		return nil, wire.Errorf(wire.CodeStateOld,
			"The node state in %s was written by an older Latchet, and this release cannot read it.", name)
	case *layout.Version > stateVersion:
		return nil, wire.Errorf(wire.CodeStateCorrupt,
			"The state file %s uses unsupported schema version %d (expected %d).", name, *layout.Version, stateVersion)
	}
	state := &State{}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, corrupt(err)
	}
	if _, err := wire.ParseNodeID(state.NodeID); err != nil {
		return nil, corrupt("node_id is not a node key")
	}
	if _, err := wire.ParseNodeID(state.ServerKey); err != nil {
		return nil, corrupt("server_key is not a server key")
	}
	if _, err := wire.ParseNetworkID(state.Network.ID); err != nil || !wire.ValidLabel(state.Name) {
		return nil, corrupt("the name or the network is not valid")
	}
	if _, err := state.Endpoints(); err != nil {
		return nil, err
	}
	return state, nil
}

func corruptLockState() error {
	return wire.Errorf(wire.CodeStateCorrupt, "The saved lock state does not describe this node.").
		WithHint("Remove the state directory and join the network again with a join key.")
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// HasLock reports whether the state directory already pins a network lock.
func (d *Dir) HasLock() (bool, error) {
	saved, err := d.LoadLock()
	if err != nil {
		return false, err
	}
	return saved != nil, nil
}

// LoadLock reads and validates lock.json, returning nil when the file does not exist.
func (d *Dir) LoadLock() (*LockState, error) {
	if d.path == "" {
		return nil, nil
	}
	data, err := d.read(lockStateFile, "lock state", maxLockBytes)
	if data == nil || err != nil {
		return nil, err
	}
	var rec lockStateInput
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, corruptLockState()
	}
	if rec.Required == nil || !*rec.Required ||
		rec.PolicyVersion == nil || *rec.PolicyVersion == 0 ||
		rec.PolicySHA256 == nil ||
		rec.RevokedGrants == nil ||
		rec.RevokedNodes == nil ||
		rec.RevokedBefore == nil ||
		rec.NetworkKey == nil || *rec.NetworkKey == "" ||
		rec.Grant == nil || *rec.Grant == "" ||
		rec.Member == nil || *rec.Member == "" {
		return nil, corruptLockState()
	}
	if *rec.PolicySHA256 != "" && !validSHA256Hex(*rec.PolicySHA256) {
		return nil, corruptLockState()
	}
	rawGrants := *rec.RevokedGrants
	rawNodes := *rec.RevokedNodes
	if len(rawGrants) > wire.MaxRevokedGrants || len(rawNodes) > wire.MaxRevokedNodes {
		return nil, corruptLockState()
	}
	networkKey, err := wire.ParseNodeID(*rec.NetworkKey)
	if err != nil {
		return nil, corruptLockState()
	}
	grants := make([]wire.GrantID, len(rawGrants))
	for i, g := range rawGrants {
		grants[i] = wire.GrantID(g)
		if i > 0 && grants[i-1].Compare(grants[i]) >= 0 {
			return nil, corruptLockState()
		}
	}
	nodes := make([]wire.NodeID, len(rawNodes))
	for i, text := range rawNodes {
		id, err := wire.ParseNodeID(text)
		if err != nil {
			return nil, corruptLockState()
		}
		if i > 0 && nodes[i-1].Compare(id) >= 0 {
			return nil, corruptLockState()
		}
		nodes[i] = id
	}
	return &LockState{
		Required:      *rec.Required,
		PolicyVersion: *rec.PolicyVersion,
		PolicySHA256:  *rec.PolicySHA256,
		RevokedGrants: grants,
		RevokedNodes:  nodes,
		RevokedBefore: *rec.RevokedBefore,
		NetworkKey:    networkKey,
		Grant:         *rec.Grant,
		Member:        *rec.Member,
	}, nil
}

// SaveLock atomically persists lock.json with private file permissions.
func (d *Dir) SaveLock(state *LockState) error {
	if d.path == "" {
		return nil
	}
	grants := state.RevokedGrants
	if grants == nil {
		grants = []wire.GrantID{}
	}
	nodes := make([]string, len(state.RevokedNodes))
	for i, id := range state.RevokedNodes {
		nodes[i] = id.String()
	}
	rec := lockStateRecord{
		Required:      true,
		PolicyVersion: state.PolicyVersion,
		PolicySHA256:  state.PolicySHA256,
		RevokedGrants: grants,
		RevokedNodes:  nodes,
		RevokedBefore: state.RevokedBefore,
		NetworkKey:    state.NetworkKey.String(),
		Grant:         state.Grant,
		Member:        state.Member,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return wire.Errorf(wire.CodeInternal, "The network lock state could not be encoded.")
	}
	return d.write(lockStateFile, data)
}

// ReplaceServerKey follows a rotation of the server key.
func (s *State) ReplaceServerKey(key string) {
	old := s.ServerKey
	s.ServerKey = key
	s.FormerServerKeys = append(slices.DeleteFunc(s.FormerServerKeys, func(former string) bool {
		return former == old || former == key
	}), old)
	if extra := len(s.FormerServerKeys) - maxFormerServerKeys; extra > 0 {
		s.FormerServerKeys = s.FormerServerKeys[extra:]
	}
}

// Endpoints returns the saved control addresses, the last used one first.
func (s *State) Endpoints() ([]wire.Endpoint, error) {
	if len(s.ControlFallbacks) > wire.MaxExtraEndpoints {
		return nil, badEndpoints()
	}
	var out []wire.Endpoint
	for _, text := range append([]string{s.Control}, s.ControlFallbacks...) {
		endpoint, err := wire.ParseEndpoint(text)
		if err != nil {
			return nil, badEndpoints()
		}
		out = append(out, endpoint)
	}
	return out, nil
}

func badEndpoints() error {
	return wire.Errorf(wire.CodeStateCorrupt, "The saved control endpoints are not valid host:port pairs.")
}

// Primary returns the control address the node prefers.
func (s *State) Primary() (wire.Endpoint, error) {
	all, err := s.Endpoints()
	if err != nil {
		return wire.Endpoint{}, err
	}
	if s.ControlPrimary != "" {
		primary, err := wire.ParseEndpoint(s.ControlPrimary)
		if err != nil {
			return wire.Endpoint{}, wire.Errorf(wire.CodeStateCorrupt,
				"The saved primary control endpoint is not a valid host:port pair.")
		}
		for _, endpoint := range all {
			if endpoint == primary {
				return primary, nil
			}
		}
	}
	return all[0], nil
}

// SetEndpoints replaces the control addresses.
func (s *State) SetEndpoints(endpoints []wire.Endpoint, primary wire.Endpoint) {
	s.Control, s.ControlFallbacks, s.ControlPrimary = endpoints[0].String(), nil, ""
	for _, endpoint := range endpoints[1:] {
		s.ControlFallbacks = append(s.ControlFallbacks, endpoint.String())
		if endpoint == primary {
			s.ControlPrimary = primary.String()
		}
	}
}

// Save writes the registration.
func (d *Dir) Save(state *State) error {
	if d.path == "" {
		return nil
	}
	state.Version = stateVersion
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return wire.Errorf(wire.CodeInternal, "The node state could not be encoded.")
	}
	return d.write(stateFile, data)
}

// Identity returns the node key and creates it on first use.
func (d *Dir) Identity() (ed25519.PrivateKey, error) {
	if d.path == "" {
		return newKey()
	}
	path := filepath.Join(d.path, keyFile)
	if err := securePrivateFile(path); err != nil {
		return nil, ioError("secure the node key", path, err)
	}
	info, err := os.Stat(path)
	// A first write cut short leaves an empty file. No node registered with it,
	// or there would be a state file.
	if err == nil && info.Size() == 0 {
		if _, missing := os.Stat(filepath.Join(d.path, stateFile)); errors.Is(missing, fs.ErrNotExist) {
			err = fs.ErrNotExist
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		key, err := newKey()
		if err != nil {
			return nil, err
		}
		// Through a temporary file, so that a full disk leaves no half key.
		if err := d.write(keyFile, key.Seed()); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, ioError("read", path, err)
	}
	if mode := info.Mode().Perm(); modesMatter && mode&othersMayRead != 0 {
		return nil, wire.Errorf(wire.CodePermissionDenied,
			"The node key %s is readable by other local users (mode %o).", path, mode).
			WithHint(fmt.Sprintf("Run chmod 600 %s and start the node again.", path))
	}
	seed, err := d.read(keyFile, "node key", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, wire.Errorf(wire.CodeStateCorrupt, "The node key %s does not hold a %d byte ed25519 seed.", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func newKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternal, "The node key could not be used: %v.", err)
	}
	return key, nil
}

type nextKeyRecord struct {
	Key string `json:"key"`
	At  uint64 `json:"at"`
}

// LoadNextKey returns the announced server key, or nil.
func (d *Dir) LoadNextKey() (*NextKey, error) {
	if d.path == "" {
		return nil, nil
	}
	data, err := d.read(nextKeyFile, "announced server key", maxNextKey)
	if data == nil || err != nil {
		return nil, err
	}
	var record nextKeyRecord
	if err := json.Unmarshal(data, &record); err == nil && record.At != 0 {
		if key, err := wire.ParseNodeID(record.Key); err == nil {
			return &NextKey{Key: key, At: record.At}, nil
		}
	}
	return nil, wire.Errorf(wire.CodeStateCorrupt, "The announced server key file %s could not be parsed.",
		filepath.Join(d.path, nextKeyFile))
}

// SaveNextKey remembers an announced server key; nil forgets it.
func (d *Dir) SaveNextKey(next *NextKey) error {
	if d.path == "" {
		return nil
	}
	if next == nil {
		return d.remove(nextKeyFile)
	}
	data, err := json.Marshal(nextKeyRecord{next.Key.String(), next.At})
	if err != nil {
		return wire.Errorf(wire.CodeInternal, "The announced server key could not be encoded.")
	}
	return d.write(nextKeyFile, data)
}

// Clear removes the registration after the node left the network.
func (d *Dir) Clear() error {
	if d.path == "" {
		return nil
	}
	for _, name := range registrationFiles {
		if err := d.remove(name); err != nil {
			return err
		}
	}
	return nil
}

func (d *Dir) remove(name string) error {
	path := filepath.Join(d.path, name)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ioError("remove", path, err)
	}
	return nil
}

// read returns nil when the file does not exist.
func (d *Dir) read(name, what string, limit int) ([]byte, error) {
	path := filepath.Join(d.path, name)
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ioError("read", path, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, ioError("read", path, err)
	}
	if len(data) > limit {
		return nil, wire.Errorf(wire.CodeStateCorrupt, "The %s file %s is larger than %d bytes.", what, path, limit)
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
}

// write replaces a file atomically. The temporary file has its final access
// rights from the start, and a leftover from a crash is made again instead of
// being opened with whatever rights it had.
func (d *Dir) write(name string, data []byte) error {
	path := filepath.Join(d.path, name)
	temporary := path + temporaryAdded
	if err := d.remove(name + temporaryAdded); err != nil {
		return err
	}
	err := writeNewPrivate(temporary, data)
	if err == nil {
		err = os.Rename(temporary, path)
	}
	if err == nil {
		err = syncDir(d.path)
	}
	if err != nil {
		os.Remove(temporary)
		return ioError("write", path, err)
	}
	return nil
}

func ioError(action, path string, err error) error {
	return wire.Errorf(wire.CodeIoError, "Could not %s %s: %v.", action, path, err)
}

func writeAndClose(file *os.File, data []byte) error {
	_, err := file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closed := file.Close(); err == nil {
		err = closed
	}
	return err
}
