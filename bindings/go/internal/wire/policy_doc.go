package wire

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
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
	if tag, ok := strings.CutPrefix(text, "tag:"); ok {
		if !ValidLabel(tag) {
			return Selector{}, false
		}
		return Selector{Kind: SelectorTag, Value: tag}, true
	}
	if name, ok := strings.CutPrefix(text, "node:"); ok {
		if !ValidLabel(name) {
			return Selector{}, false
		}
		return Selector{Kind: SelectorNode, Value: name}, true
	}
	if name, ok := strings.CutPrefix(text, "shared:"); ok {
		if !ValidLabel(name) {
			return Selector{}, false
		}
		return Selector{Kind: SelectorShared, Value: name}, true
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

	// Routes (optional, default empty)
	if !f.null("routes") {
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

func (d *PolicyDocument) validate() error {
	if len(d.Rules) > MaxPolicyRules || len(d.Tests) > MaxPolicyTests ||
		len(d.Endpoints) > MaxIngressEndpoints || len(d.Routes) > MaxRoutes {
		return errPolicy
	}
	routeNames := make(map[string]struct{}, len(d.Routes))
	for _, route := range d.Routes {
		if !ValidLabel(route.Name) {
			return errPolicy
		}
		if _, dup := routeNames[route.Name]; dup {
			return errPolicy
		}
		routeNames[route.Name] = struct{}{}
		if len(route.Via) == 0 || len(route.Via) > MaxRouteRouters {
			return errPolicy
		}
		for i, router := range route.Via {
			if router.Kind != SelectorNode || slices.Contains(route.Via[:i], router) {
				return errPolicy
			}
		}
		if len(route.Targets) == 0 || len(route.Targets) > MaxRouteTargets {
			return errPolicy
		}
		for i, t := range route.Targets {
			if slices.Contains(route.Targets[:i], t) {
				return errPolicy
			}
		}
		if len(route.Ports) == 0 || len(route.Ports) > MaxPortsPerRule {
			return errPolicy
		}
		for i, p := range route.Ports {
			if !p.isValid() || slices.Contains(route.Ports[:i], p) {
				return errPolicy
			}
		}
		if len(route.Src) == 0 || len(route.Src) > MaxPolicyRouteSource {
			return errPolicy
		}
		for i, sel := range route.Src {
			if sel.Kind == SelectorShared || slices.Contains(route.Src[:i], sel) {
				return errPolicy
			}
		}
	}

	for _, rule := range d.Rules {
		if len(rule.Src) == 0 || len(rule.Dst) == 0 || len(rule.Ports) == 0 ||
			len(rule.Src) > MaxSelectorsPerRule || len(rule.Dst) > MaxSelectorsPerRule ||
			len(rule.Ports) > MaxPortsPerRule {
			return errPolicy
		}
		for i, sel := range rule.Src {
			if sel.Kind == SelectorShared || slices.Contains(rule.Src[:i], sel) {
				return errPolicy
			}
		}
		for i, sel := range rule.Dst {
			if slices.Contains(rule.Dst[:i], sel) {
				return errPolicy
			}
		}
		for i, p := range rule.Ports {
			if !p.isValid() || p.kind == portICMP || slices.Contains(rule.Ports[:i], p) {
				return errPolicy
			}
		}
	}

	for _, test := range d.Tests {
		if test.Src.Kind == SelectorShared || !test.Port.isSinglePort() || !test.Port.isValid() {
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
		if ep.Gateway.Kind != SelectorNode || ep.Target.Kind != SelectorNode || ep.Gateway.Value == ep.Target.Value {
			return errPolicy
		}
		if !ep.Listen.singleTCP() || !ep.Port.singleTCP() {
			return errPolicy
		}
		if ep.Listen.lo < DefaultIngressMin || ep.Listen.lo > DefaultIngressMax {
			return errPolicy
		}
		if len(ep.AllowCIDRs) == 0 || len(ep.AllowCIDRs) > MaxIngressCIDRs {
			return errPolicy
		}
		for i, cidr := range ep.AllowCIDRs {
			if slices.Contains(ep.AllowCIDRs[:i], cidr) {
				return errPolicy
			}
		}
		key := gwPort{gw: ep.Gateway.Value, port: ep.Listen.lo}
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
	year, ok1 := parseFixedDigits(text[0:4])
	month, ok2 := parseFixedDigits(text[5:7])
	day, ok3 := parseFixedDigits(text[8:10])
	hour, ok4 := parseFixedDigits(text[11:13])
	minute, ok5 := parseFixedDigits(text[14:16])
	second, ok6 := parseFixedDigits(text[17:19])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return 0, false
	}
	if month < 1 || month > 12 || day == 0 || day > daysInMonth(int64(year), month) ||
		hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	days := daysFromCivil(int64(year), month, day)
	if days < 0 {
		return 0, false
	}
	return uint64(days)*86400 + uint64(hour)*3600 + uint64(minute)*60 + uint64(second), true
}

func parseFixedDigits(text string) (uint32, bool) {
	var v uint32
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint32(c-'0')
	}
	return v, true
}

func isLeapYear(year int64) bool {
	return year%4 == 0 && (year%100 != 0 || year%400 == 0)
}

func daysInMonth(year int64, month uint32) uint32 {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if isLeapYear(year) {
			return 29
		}
		return 28
	default:
		return 0
	}
}

func daysFromCivil(year int64, month, day uint32) int64 {
	if month <= 2 {
		year--
	}
	era := year / 400
	if year < 0 {
		era = (year - 399) / 400
	}
	yoe := uint64(year - era*400)
	var monthShifted uint64
	if month > 2 {
		monthShifted = uint64(month - 3)
	} else {
		monthShifted = uint64(month + 9)
	}
	doy := (153*monthShifted+2)/5 + uint64(day) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + int64(doe) - 719468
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
	table := make(map[NodeID]AllowList)
	for _, peer := range peers {
		var specs []PortSpec
		for _, rule := range doc.Rules {
			srcMatch := false
			for _, sel := range rule.Src {
				if sel.Matches(src, poisoned) {
					srcMatch = true
					break
				}
			}
			if !srcMatch {
				continue
			}
			dstMatch := false
			for _, sel := range rule.Dst {
				if sel.Matches(peer.Ident, poisoned) {
					dstMatch = true
					break
				}
			}
			if dstMatch {
				specs = append(specs, rule.Ports...)
			}
		}
		list := CanonicalAllowList(specs)
		if len(list) > 0 {
			table[peer.Key] = list
		}
	}
	return table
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
