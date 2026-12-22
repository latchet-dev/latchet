package wire

import "strings"

// NameEntry is one custom name of the network and the nodes it stands for.
type NameEntry struct {
	Name    string
	Targets []NodeID
}

// parseHostPattern checks and lowercases a host name, optionally with a
// leading "*." wildcard.
func parseHostPattern(text string) (string, bool) {
	if text == "" || len(text) > MaxHostPattern {
		return "", false
	}
	lowered := lowerASCII(text)
	name := strings.TrimPrefix(lowered, "*.")
	if strings.Trim(lowered, "0123456789.") == "" {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if !ValidLabel(label) {
			return "", false
		}
	}
	return lowered, true
}

// lowerASCII leaves everything outside ASCII alone, so no other character can
// fold into an allowed one.
func lowerASCII(text string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}, text)
}

func parseName(text string) (string, bool) {
	name, ok := parseHostPattern(text)
	return name, ok && strings.Contains(strings.TrimPrefix(name, "*."), ".")
}

// validSuffix accepts a name of two labels or more, or a single label that no
// public top level domain can be: one with a hyphen or a digit.
func validSuffix(text string) bool {
	if strings.HasPrefix(text, "*.") {
		return false
	}
	if _, ok := parseName(text); ok {
		return true
	}
	_, ok := parseHostPattern(text)
	return ok && !strings.Contains(text, ".") && strings.ContainsAny(text, "-0123456789")
}

func (f *fields) names(name string) []NameEntry {
	if f.null(name) {
		return nil
	}
	items := f.list(name, MaxNames)
	out := make([]NameEntry, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "name", "targets")
		text := entry.str("name")
		canonical, ok := parseName(text)
		if !ok || canonical != text || len(out) > 0 && out[len(out)-1].Name >= text {
			entry.fail()
		}
		var targets []NodeID
		for _, raw := range entry.list("targets", MaxNameTargets) {
			target := entry.open(raw, "kind", "key")
			if target.str("kind") != "node" {
				target.fail()
			}
			key := target.node("key")
			if len(targets) > 0 && targets[len(targets)-1].Compare(key) >= 0 {
				target.fail()
			}
			targets = append(targets, key)
			entry.close(target)
		}
		if len(targets) == 0 {
			entry.fail()
		}
		f.close(entry)
		if f.err != nil {
			return nil
		}
		out = append(out, NameEntry{Name: text, Targets: targets})
	}
	return out
}

func (f *fields) node(name string) NodeID {
	id, err := ParseNodeID(f.str(name))
	if err != nil {
		f.fail()
	}
	return id
}

// LookupName finds the entry for a host: the exact name first, then the
// longest wildcard that covers it.
func LookupName(entries []NameEntry, host string) *NameEntry {
	host = lowerASCII(strings.TrimRight(host, "."))
	var best *NameEntry
	for i := range entries {
		entry := &entries[i]
		if entry.Name == host {
			return entry
		}
		if patternMatches(entry.Name, host) && entry.Name != host &&
			(best == nil || len(entry.Name) > len(best.Name)) {
			best = entry
		}
	}
	return best
}

// patternMatches reports whether a lowercase host falls under a pattern.
func patternMatches(pattern, host string) bool {
	suffix, wildcard := strings.CutPrefix(pattern, "*")
	if !wildcard {
		return pattern == host
	}
	return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
}
