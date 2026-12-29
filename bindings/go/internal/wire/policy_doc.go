package wire

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// SelectorKind distinguishes the four policy selector forms.
type SelectorKind uint8

const (
	SelectorAny SelectorKind = iota
	SelectorTag
	SelectorNode
	SelectorShared
)

// Selector names the nodes a policy rule, route, test, or endpoint applies to.
type Selector struct {
	Kind  SelectorKind
	Value string
}

// ParseSelector parses "*", "tag:<t>", "node:<name>", or "shared:<name>".
func ParseSelector(text string) (Selector, bool) {
	if text == "*" {
		return Selector{Kind: SelectorAny}, true
	}
	prefix, val, ok := strings.Cut(text, ":")
	if !ok || !ValidLabel(val) {
		return Selector{}, false
	}
	switch prefix {
	case "tag":
		return Selector{Kind: SelectorTag, Value: val}, true
	case "node":
		return Selector{Kind: SelectorNode, Value: val}, true
	case "shared":
		return Selector{Kind: SelectorShared, Value: val}, true
	}
	return Selector{}, false
}

// NodeIdent is the verified identity of a node for selector matching.
type NodeIdent struct {
	Name string
	Tags []string
}

// Matches reports whether the selector matches ident, treating any name in
// poisoned as unresolvable for node: selectors while leaving tag: selectors intact.
func (s Selector) Matches(ident NodeIdent, poisoned map[string]bool) bool {
	switch s.Kind {
	case SelectorAny:
		return true
	case SelectorTag:
		return slices.Contains(ident.Tags, s.Value)
	case SelectorNode:
		return ident.Name == s.Value && !poisoned[s.Value]
	case SelectorShared:
		return false
	default:
		return false
	}
}

// PolicyRule is one allow rule in a policy document.
type PolicyRule struct {
	Src   []Selector
	Dst   []Selector
	Ports []PortSpec
}

// PolicyTest is one self-test entry in a policy document.
type PolicyTest struct {
	Src    Selector
	Dst    Selector
	Port   PortSpec
	Expect string
}

// PolicyEndpoint is one public ingress endpoint authored in a policy document.
type PolicyEndpoint struct {
	Name       string
	Gateway    Selector
	Listen     PortSpec
	Target     Selector
	Port       PortSpec
	AllowCIDRs []netip.Prefix
	ExpiresAt  *uint64
}

// PolicyRoute is one route authored in a policy document.
type PolicyRoute struct {
	Name    string
	Via     []Selector
	Targets []RouteTarget
	Ports   []PortSpec
	Src     []Selector
}

// PolicyDocument is a validated policy document embedded in a signed policy.
type PolicyDocument struct {
	Rules     []PolicyRule
	Tests     []PolicyTest
	Endpoints []PolicyEndpoint
	Routes    []PolicyRoute
}

var errPolicy = errors.New("policy document is not valid")

// ParsePolicyDocument parses and validates a policy JSON document using the
// strict wire JSON profile and the default ingress port range (1024..=65535).
func ParsePolicyDocument(data []byte) (*PolicyDocument, error) {
	if len(data) == 0 || len(data) > MaxPolicyFileBytes {
		return nil, errPolicy
	}
	obj, err := ParseObject(data)
	if err != nil {
		return nil, errPolicy
	}
	var root fields
	f := root.open(obj, "rules", "tests", "endpoints", "routes")
	doc := &PolicyDocument{}

	// Rules (required)
	rawRules := f.list("rules", MaxPolicyRules)
	if f.err != nil {
		return nil, errPolicy
	}
	doc.Rules = make([]PolicyRule, 0, len(rawRules))
	for _, item := range rawRules {
		entry := f.open(item, "src", "dst", "ports")
		rule := PolicyRule{
			Src:   entry.selectors("src", MaxSelectorsPerRule),
			Dst:   entry.selectors("dst", MaxSelectorsPerRule),
			Ports: entry.portSpecs("ports", MaxPortsPerRule),
		}
		f.close(entry)
		if f.err != nil {
			return nil, errPolicy
		}
		doc.Rules = append(doc.Rules, rule)
	}

	// Tests (required)
	rawTests := f.list("tests", MaxPolicyTests)
	if f.err != nil {
		return nil, errPolicy
	}
	doc.Tests = make([]PolicyTest, 0, len(rawTests))
	for _, item := range rawTests {
		entry := f.open(item, "src", "dst", "port", "expect")
		src, okSrc := ParseSelector(entry.str("src"))
		dst, okDst := ParseSelector(entry.str("dst"))
		port, okPort := parsePortSpec(entry.str("port"))
		expect := entry.str("expect")
		if !okSrc || !okDst || !okPort || (expect != "allow" && expect != "deny") {
			entry.fail()
		}
		f.close(entry)
		if f.err != nil {
			return nil, errPolicy
		}
		doc.Tests = append(doc.Tests, PolicyTest{Src: src, Dst: dst, Port: port, Expect: expect})
	}

	// Endpoints (required)
	rawEndpoints := f.list("endpoints", MaxIngressEndpoints)
	if f.err != nil {
		return nil, errPolicy
	}
	doc.Endpoints = make([]PolicyEndpoint, 0, len(rawEndpoints))
	for _, item := range rawEndpoints {
		entry := f.open(item, "name", "gateway", "listen", "target", "port", "allow_cidrs", "expires_at")
		name := entry.str("name")
		gw, okGW := ParseSelector(entry.str("gateway"))
		listen, okListen := parsePortSpec(entry.str("listen"))
		target, okTarget := ParseSelector(entry.str("target"))
		port, okPort := parsePortSpec(entry.str("port"))
		rawCIDRs := entry.strings("allow_cidrs", MaxIngressCIDRs)
		var cidrs []netip.Prefix
		for _, text := range rawCIDRs {
			prefix, ok := parseCIDR(text)
			if !ok {
				entry.fail()
				break
			}
			cidrs = append(cidrs, prefix)
		}
		var expiresAt *uint64
		if !entry.null("expires_at") {
			ts, ok := parseUTCTimestamp(entry.str("expires_at"))
			if !ok {
				entry.fail()
			} else {
				expiresAt = &ts
			}
		}
		if !ValidLabel(name) || !okGW || !okListen || !okTarget || !okPort {
			entry.fail()
		}
		f.close(entry)
		if f.err != nil {
			return nil, errPolicy
		}
		doc.Endpoints = append(doc.Endpoints, PolicyEndpoint{
			Name:       name,
			Gateway:    gw,
			Listen:     listen,
			Target:     target,
			Port:       port,
			AllowCIDRs: cidrs,
			ExpiresAt:  expiresAt,
		})
	}

	// Routes (optional, default empty; explicit null is refused to match Rust)
	if f.has("routes") {
		rawRoutes := f.list("routes", MaxRoutes)
		if f.err != nil {
			return nil, errPolicy
		}
		doc.Routes = make([]PolicyRoute, 0, len(rawRoutes))
		for _, item := range rawRoutes {
			entry := f.open(item, "name", "via", "targets", "ports", "src")
			name := entry.str("name")
			via := entry.routeVia("via")
			rawTargets := entry.strings("targets", MaxRouteTargets)
			var targets []RouteTarget
			for _, text := range rawTargets {
				t, ok := parseRouteTarget(text)
				if !ok {
					entry.fail()
					break
				}
				targets = append(targets, t)
			}
			ports := entry.portSpecs("ports", MaxPortsPerRule)
			src := entry.selectors("src", MaxPolicyRouteSource)
			f.close(entry)
			if f.err != nil {
				return nil, errPolicy
			}
			doc.Routes = append(doc.Routes, PolicyRoute{
				Name:    name,
				Via:     via,
				Targets: targets,
				Ports:   ports,
				Src:     src,
			})
		}
	}

	if f.err != nil {
		return nil, errPolicy
	}
	if err := doc.validate(); err != nil {
		return nil, err
	}
	return doc, nil
}

func (f *fields) selectors(name string, limit int) []Selector {
	texts := f.strings(name, limit)
	out := make([]Selector, 0, len(texts))
	for _, text := range texts {
		sel, ok := ParseSelector(text)
		if !ok {
			f.fail()
			return nil
		}
		out = append(out, sel)
	}
	return out
}

func (f *fields) portSpecs(name string, limit int) []PortSpec {
	texts := f.strings(name, limit)
	out := make([]PortSpec, 0, len(texts))
	for _, text := range texts {
		spec, ok := parsePortSpec(text)
		if !ok {
			f.fail()
			return nil
		}
		out = append(out, spec)
	}
	return out
}

func (f *fields) routeVia(name string) []Selector {
	if f.err != nil {
		return nil
	}
	raw, ok := f.object[name]
	if !ok {
		f.fail()
		return nil
	}
	switch v := raw.(type) {
	case string:
		sel, ok := ParseSelector(v)
		if !ok {
			f.fail()
			return nil
		}
		return []Selector{sel}
	case []any:
		if len(v) == 0 || len(v) > MaxRouteRouters {
			f.fail()
			return nil
		}
		out := make([]Selector, 0, len(v))
		for _, item := range v {
			text, ok := item.(string)
			if !ok {
				f.fail()
				return nil
			}
			sel, ok := ParseSelector(text)
			if !ok {
				f.fail()
				return nil
			}
			out = append(out, sel)
		}
		return out
	default:
		f.fail()
		return nil
	}
}

// MatchesAny reports whether any selector in sels matches ident.
func MatchesAny(sels []Selector, ident NodeIdent, poisoned map[string]bool) bool {
	for _, s := range sels {
		if s.Matches(ident, poisoned) {
			return true
		}
	}
	return false
}

func hasDup[T comparable](s []T) bool {
	for i, v := range s {
		if slices.Contains(s[:i], v) {
			return true
		}
	}
	return false
}

func (d *PolicyDocument) validate() error {
	if len(d.Rules) > MaxPolicyRules || len(d.Tests) > MaxPolicyTests ||
		len(d.Endpoints) > MaxIngressEndpoints || len(d.Routes) > MaxRoutes {
		return errPolicy
	}
	routeNames := make(map[string]struct{}, len(d.Routes))
	for _, r := range d.Routes {
		if !ValidLabel(r.Name) {
			return errPolicy
		}
		if _, dup := routeNames[r.Name]; dup {
			return errPolicy
		}
		routeNames[r.Name] = struct{}{}
		if len(r.Via) == 0 || len(r.Via) > MaxRouteRouters || hasDup(r.Via) ||
			len(r.Targets) == 0 || len(r.Targets) > MaxRouteTargets || hasDup(r.Targets) ||
			len(r.Ports) == 0 || len(r.Ports) > MaxPortsPerRule || hasDup(r.Ports) ||
			len(r.Src) == 0 || len(r.Src) > MaxPolicyRouteSource || hasDup(r.Src) {
			return errPolicy
		}
		for _, router := range r.Via {
			if router.Kind != SelectorNode {
				return errPolicy
			}
		}
		for _, p := range r.Ports {
			if !p.isValid() {
				return errPolicy
			}
		}
		for _, sel := range r.Src {
			if sel.Kind == SelectorShared {
				return errPolicy
			}
		}
	}
	for _, r := range d.Rules {
		if len(r.Src) == 0 || len(r.Dst) == 0 || len(r.Ports) == 0 ||
			len(r.Src) > MaxSelectorsPerRule || len(r.Dst) > MaxSelectorsPerRule ||
			len(r.Ports) > MaxPortsPerRule || hasDup(r.Src) || hasDup(r.Dst) || hasDup(r.Ports) {
			return errPolicy
		}
		for _, sel := range r.Src {
			if sel.Kind == SelectorShared {
				return errPolicy
			}
		}
		for _, p := range r.Ports {
			if !p.isValid() || p.kind == portICMP {
				return errPolicy
			}
		}
	}
	for _, t := range d.Tests {
		if t.Src.Kind == SelectorShared || !t.Port.isSinglePort() || !t.Port.isValid() {
			return errPolicy
		}
	}
	epNames := make(map[string]struct{}, len(d.Endpoints))
	type gwPort struct {
		gw   string
		port uint16
	}
	listens := make(map[gwPort]struct{}, len(d.Endpoints))
	gwCounts := make(map[string]int, len(d.Endpoints))
	for _, ep := range d.Endpoints {
		if _, dup := epNames[ep.Name]; dup {
			return errPolicy
		}
		epNames[ep.Name] = struct{}{}
		if ep.Gateway.Kind != SelectorNode || ep.Target.Kind != SelectorNode || ep.Gateway.Value == ep.Target.Value ||
			!ep.Listen.singleTCP() || !ep.Port.singleTCP() ||
			ep.Listen.lo < DefaultIngressMin || ep.Listen.lo > DefaultIngressMax ||
			len(ep.AllowCIDRs) == 0 || len(ep.AllowCIDRs) > MaxIngressCIDRs || hasDup(ep.AllowCIDRs) {
			return errPolicy
		}
		key := gwPort{ep.Gateway.Value, ep.Listen.lo}
		if _, dup := listens[key]; dup {
			return errPolicy
		}
		listens[key] = struct{}{}
		gwCounts[ep.Gateway.Value]++
		if gwCounts[ep.Gateway.Value] > MaxIngressPerGateway {
			return errPolicy
		}
	}
	return nil
}

// parseUTCTimestamp parses the exact RFC 3339 UTC form YYYY-MM-DDTHH:MM:SSZ
// on or after 1970-01-01T00:00:00Z.
func parseUTCTimestamp(text string) (uint64, bool) {
	if len(text) != 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
		text[13] != ':' || text[16] != ':' || text[19] != 'Z' {
		return 0, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil || t.Unix() < 0 {
		return 0, false
	}
	return uint64(t.Unix()), true
}

// CanonicalAllowList builds the canonical AllowList from arbitrary PortSpecs,
// matching Rust's AllowList::canonicalise.
func CanonicalAllowList(specs []PortSpec) AllowList {
	hasICMP := false
	hasAny := false
	for _, s := range specs {
		if s.kind == portICMP {
			hasICMP = true
		} else if s.kind == portAny {
			hasAny = true
		}
	}
	if hasAny {
		out := AllowList{{kind: portAny}}
		if hasICMP {
			out = append(out, PortSpec{kind: portICMP})
		}
		return out
	}
	type portRangePair struct{ lo, hi uint16 }
	var tcp, udp []portRangePair
	for _, s := range specs {
		if s.kind == portRange {
			if s.proto == TCP {
				tcp = append(tcp, portRangePair{s.lo, s.hi})
			} else {
				udp = append(udp, portRangePair{s.lo, s.hi})
			}
		}
	}
	merge := func(ranges []portRangePair) []portRangePair {
		slices.SortFunc(ranges, func(a, b portRangePair) int {
			if a.lo != b.lo {
				return int(a.lo) - int(b.lo)
			}
			return int(a.hi) - int(b.hi)
		})
		var merged []portRangePair
		for _, r := range ranges {
			if n := len(merged); n > 0 && uint32(r.lo) <= uint32(merged[n-1].hi)+1 {
				if r.hi > merged[n-1].hi {
					merged[n-1].hi = r.hi
				}
			} else {
				merged = append(merged, r)
			}
		}
		return merged
	}
	tcpMerged := merge(tcp)
	udpMerged := merge(udp)
	tcpFull := len(tcpMerged) == 1 && tcpMerged[0].lo == 1 && tcpMerged[0].hi == 65535
	udpFull := len(udpMerged) == 1 && udpMerged[0].lo == 1 && udpMerged[0].hi == 65535
	if tcpFull && udpFull {
		out := AllowList{{kind: portAny}}
		if hasICMP {
			out = append(out, PortSpec{kind: portICMP})
		}
		return out
	}
	out := make(AllowList, 0, len(tcpMerged)+len(udpMerged)+1)
	for _, r := range tcpMerged {
		out = append(out, PortSpec{kind: portRange, proto: TCP, lo: r.lo, hi: r.hi})
	}
	for _, r := range udpMerged {
		out = append(out, PortSpec{kind: portRange, proto: UDP, lo: r.lo, hi: r.hi})
	}
	if hasICMP {
		out = append(out, PortSpec{kind: portICMP})
	}
	return out
}

// TCPPortSpec returns a single-port TCP PortSpec.
func TCPPortSpec(port uint16) PortSpec {
	return PortSpec{kind: portRange, proto: TCP, lo: port, hi: port}
}

// SingleTCPPort returns the port if s is a single TCP port >= 1.
func (s PortSpec) SingleTCPPort() (uint16, bool) {
	if s.singleTCP() {
		return s.lo, true
	}
	return 0, false
}

func (s PortSpec) isValid() bool {
	if s.kind == portAny || s.kind == portICMP {
		return true
	}
	return s.lo >= 1 && s.lo <= s.hi
}

func (s PortSpec) isSinglePort() bool {
	return s.kind == portRange && s.lo == s.hi
}

// PeerIdent pairs a peer's NodeID with its verified NodeIdent.
type PeerIdent struct {
	Key   NodeID
	Ident NodeIdent
}

// LocalAllowOutWith computes the canonical outbound allow list from src to each
// peer under doc, applying poisoned-name rules to node: selectors.
func LocalAllowOutWith(doc *PolicyDocument, src NodeIdent, peers []PeerIdent, poisoned map[string]bool) map[NodeID]AllowList {
	sm := newSelfMatcher(src, poisoned)
	var outBuilder allowBucketBuilder
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		if len(rule.Ports) == 0 || !sm.matchesAny(rule.Src) {
			continue
		}
		outBuilder.addSelectors(rule.Dst, rule.Ports, poisoned)
	}
	outBuckets := outBuilder.finish()
	table := make(map[NodeID]AllowList)
	if outBuckets.isEmpty() {
		return table
	}
	for _, peer := range peers {
		if list := outBuckets.evaluate(peer.Ident); len(list) > 0 {
			table[peer.Key] = list
		}
	}
	return table
}

// LocalAllowTablesWith computes both canonical outbound (self -> peer) and
// inbound (peer -> self) allow tables in a single scan of doc.Rules, applying
// poisoned-name rules to node: selectors.
func LocalAllowTablesWith(doc *PolicyDocument, self NodeIdent, peers []PeerIdent, poisoned map[string]bool) (map[NodeID]AllowList, map[NodeID]AllowList) {
	sm := newSelfMatcher(self, poisoned)
	var outBuilder, inBuilder allowBucketBuilder
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		if len(rule.Ports) == 0 {
			continue
		}
		if sm.matchesAny(rule.Src) {
			outBuilder.addSelectors(rule.Dst, rule.Ports, poisoned)
		}
		if sm.matchesAny(rule.Dst) {
			inBuilder.addSelectors(rule.Src, rule.Ports, poisoned)
		}
	}
	outBuckets := outBuilder.finish()
	inBuckets := inBuilder.finish()
	allowOut := make(map[NodeID]AllowList)
	allowIn := make(map[NodeID]AllowList)
	if outBuckets.isEmpty() && inBuckets.isEmpty() {
		return allowOut, allowIn
	}
	for _, peer := range peers {
		if !outBuckets.isEmpty() {
			if list := outBuckets.evaluate(peer.Ident); len(list) > 0 {
				allowOut[peer.Key] = list
			}
		}
		if !inBuckets.isEmpty() {
			if list := inBuckets.evaluate(peer.Ident); len(list) > 0 {
				allowIn[peer.Key] = list
			}
		}
	}
	return allowOut, allowIn
}

type selfMatcher struct {
	name         string
	namePoisoned bool
	tags         map[string]struct{}
}

func newSelfMatcher(ident NodeIdent, poisoned map[string]bool) selfMatcher {
	var tags map[string]struct{}
	if len(ident.Tags) > 0 {
		tags = make(map[string]struct{}, len(ident.Tags))
		for _, t := range ident.Tags {
			tags[t] = struct{}{}
		}
	}
	return selfMatcher{
		name:         ident.Name,
		namePoisoned: poisoned[ident.Name],
		tags:         tags,
	}
}

func (m *selfMatcher) matchesAny(selectors []Selector) bool {
	for _, s := range selectors {
		switch s.Kind {
		case SelectorAny:
			return true
		case SelectorTag:
			if _, ok := m.tags[s.Value]; ok {
				return true
			}
		case SelectorNode:
			if !m.namePoisoned && m.name == s.Value {
				return true
			}
		}
	}
	return false
}

type allowBucketBuilder struct {
	any    []PortSpec
	byTag  map[string][]PortSpec
	byNode map[string][]PortSpec
}

func (b *allowBucketBuilder) addSelectors(selectors []Selector, ports []PortSpec, poisoned map[string]bool) {
	// A wildcard covers every peer, so individual tag/node buckets need no
	// duplicate copy of the same rule's ports.
	for _, s := range selectors {
		if s.Kind == SelectorAny {
			b.any = append(b.any, ports...)
			return
		}
	}
	for _, s := range selectors {
		switch s.Kind {
		case SelectorTag:
			if b.byTag == nil {
				b.byTag = make(map[string][]PortSpec)
			}
			b.byTag[s.Value] = append(b.byTag[s.Value], ports...)
		case SelectorNode:
			// Poisoned names are excluded here so per-peer lookup does not
			// need to re-check the poisoned set.
			if poisoned[s.Value] {
				continue
			}
			if b.byNode == nil {
				b.byNode = make(map[string][]PortSpec)
			}
			b.byNode[s.Value] = append(b.byNode[s.Value], ports...)
		}
	}
}

func (b *allowBucketBuilder) finish() allowBuckets {
	out := allowBuckets{
		any: CanonicalAllowList(b.any),
	}
	if len(b.byTag) > 0 {
		out.byTag = make(map[string]AllowList, len(b.byTag))
		for tag, specs := range b.byTag {
			if list := CanonicalAllowList(specs); len(list) > 0 {
				out.byTag[tag] = list
			}
		}
	}
	if len(b.byNode) > 0 {
		out.byNode = make(map[string]AllowList, len(b.byNode))
		for name, specs := range b.byNode {
			if list := CanonicalAllowList(specs); len(list) > 0 {
				out.byNode[name] = list
			}
		}
	}
	return out
}

type allowBuckets struct {
	any    AllowList
	byTag  map[string]AllowList
	byNode map[string]AllowList
}

func (b *allowBuckets) isEmpty() bool {
	return len(b.any) == 0 && len(b.byTag) == 0 && len(b.byNode) == 0
}

func (b *allowBuckets) evaluate(peer NodeIdent) AllowList {
	var first AllowList
	var merged []PortSpec
	push := func(list AllowList) {
		if len(merged) == 0 {
			if len(first) > 0 {
				merged = make([]PortSpec, 0, len(first)+len(list))
				merged = append(merged, first...)
				merged = append(merged, list...)
				first = nil
			} else {
				first = list
			}
		} else {
			merged = append(merged, list...)
		}
	}
	if len(b.any) > 0 {
		push(b.any)
	}
	if len(b.byNode) > 0 {
		if list, ok := b.byNode[peer.Name]; ok {
			push(list)
		}
	}
	if len(b.byTag) > 0 {
		for _, tag := range peer.Tags {
			if list, ok := b.byTag[tag]; ok {
				push(list)
			}
		}
	}
	if len(merged) > 0 {
		return CanonicalAllowList(merged)
	}
	if len(first) > 0 {
		return slices.Clone(first)
	}
	return nil
}

// ServiceTag is one service FQDN reserved by a signed destination svc-* tag.
type ServiceTag struct {
	Name string
	Tag  string
}

// IsReservedLabel reports whether label is a Windows auto-discovery reserved label.
func IsReservedLabel(label string) bool {
	return strings.EqualFold(label, "wpad") || strings.EqualFold(label, "isatap")
}

// SignedServiceTags derives the sorted list of service names reserved by svc-*
// destination tags in a signed policy document.
func SignedServiceTags(doc *PolicyDocument, suffix string) []ServiceTag {
	var services []ServiceTag
	for _, rule := range doc.Rules {
		for _, sel := range rule.Dst {
			if sel.Kind != SelectorTag {
				continue
			}
			label, ok := strings.CutPrefix(sel.Value, "svc-")
			if !ok || IsReservedLabel(label) || !ValidLabel(label) {
				continue
			}
			name := label + "." + suffix
			idx, found := slices.BinarySearchFunc(services, name, func(s ServiceTag, target string) int {
				return strings.Compare(s.Name, target)
			})
			if !found && len(services) <= MaxNames {
				services = slices.Insert(services, idx, ServiceTag{Name: name, Tag: sel.Value})
			}
		}
	}
	return services
}

// OutsideSuffix reports whether a custom name is outside the managed network
// suffix (including wildcards that would cover the suffix).
func OutsideSuffix(name, suffix string) bool {
	under := func(n, domain string) bool {
		if n == domain {
			return true
		}
		prefix, ok := strings.CutSuffix(n, domain)
		return ok && strings.HasSuffix(prefix, ".")
	}
	if under(name, suffix) {
		return false
	}
	if domain, ok := strings.CutPrefix(name, "*."); ok && under(suffix, domain) {
		return false
	}
	return true
}

// ParseCustomName validates a custom name (exact or wildcard) and returns its
// canonical lowercase form.
func ParseCustomName(text string) (string, bool) {
	return parseName(text)
}
