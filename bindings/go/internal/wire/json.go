package wire

import (
	"errors"
	"strconv"
	"unicode/utf8"
)

// The wire JSON profile is narrower than encoding/json: one object at the top,
// no duplicate member, no fraction or exponent, integers inside the safe
// range, bounded nesting, valid UTF-8 and case-sensitive names. encoding/json
// silently accepts most of what the profile forbids, so this package parses
// the text itself.

var (
	errSyntax    = errors.New("not valid json")
	errNotObject = errors.New("the top level value must be a json object")
	errTooDeep   = errors.New("json nesting is deeper than 32 levels")
	errDuplicate = errors.New("duplicate json member name")
	errNotInt    = errors.New("json numbers must be integers without fraction or exponent")
	errIntRange  = errors.New("json integer is outside the safe range")
	errBadString = errors.New("json string is not valid utf-8 or contains an invalid escape")
	errSchema    = errors.New("json document does not match the expected schema")
)

// Object is a parsed JSON object. Values are nil, bool, int64, string, []any
// and Object.
type Object map[string]any

// ParseObject parses one JSON object under the wire profile.
func ParseObject(data []byte) (Object, error) {
	p := jsonParser{data: data}
	p.space()
	if p.peek() != '{' {
		return nil, errNotObject
	}
	value, err := p.value()
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(data) {
		return nil, errSyntax
	}
	return value.(Object), nil
}

type jsonParser struct {
	data  []byte
	pos   int
	depth int
}

// peek returns the next byte, or zero at the end: a NUL is never valid JSON
// outside a string, so the two cases need no distinction.
func (p *jsonParser) peek() byte {
	if p.pos >= len(p.data) {
		return 0
	}
	return p.data[p.pos]
}

func (p *jsonParser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) literal(text string, value any) (any, error) {
	end := p.pos + len(text)
	if end > len(p.data) || string(p.data[p.pos:end]) != text {
		return nil, errSyntax
	}
	p.pos = end
	return value, nil
}

func (p *jsonParser) value() (any, error) {
	p.space()
	switch c := p.peek(); {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	}
	return nil, errSyntax
}

func (p *jsonParser) enter() error {
	p.depth++
	p.pos++
	if p.depth > MaxJSONDepth {
		return errTooDeep
	}
	p.space()
	return nil
}

func (p *jsonParser) object() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	out := Object{}
	if p.peek() == '}' {
		p.pos++
		p.depth--
		return out, nil
	}
	for {
		p.space()
		if p.peek() != '"' {
			return nil, errSyntax
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, known := out[key]; known {
			return nil, errDuplicate
		}
		p.space()
		if p.peek() != ':' {
			return nil, errSyntax
		}
		p.pos++
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		out[key] = value
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			p.depth--
			return out, nil
		default:
			return nil, errSyntax
		}
	}
}

func (p *jsonParser) array() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	out := []any{}
	if p.peek() == ']' {
		p.pos++
		p.depth--
		return out, nil
	}
	for {
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, value)
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			p.depth--
			return out, nil
		default:
			return nil, errSyntax
		}
	}
}

func (p *jsonParser) str() (string, error) {
	p.pos++
	start := p.pos
	// Most strings carry no escape and can be taken as they are.
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			raw := p.data[start:p.pos]
			p.pos++
			if !utf8.Valid(raw) {
				return "", errBadString
			}
			return string(raw), nil
		}
		if c == '\\' {
			break
		}
		if c < 0x20 {
			return "", errSyntax
		}
		p.pos++
	}
	out := append([]byte(nil), p.data[start:p.pos]...)
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		p.pos++
		switch {
		case c == '"':
			if !utf8.Valid(out) {
				return "", errBadString
			}
			return string(out), nil
		case c == '\\':
			var err error
			if out, err = p.escape(out); err != nil {
				return "", err
			}
		case c < 0x20:
			return "", errSyntax
		default:
			out = append(out, c)
		}
	}
	return "", errSyntax
}

func (p *jsonParser) escape(out []byte) ([]byte, error) {
	c := p.peek()
	p.pos++
	switch c {
	case '"', '\\', '/':
		return append(out, c), nil
	case 'b':
		return append(out, '\b'), nil
	case 'f':
		return append(out, '\f'), nil
	case 'n':
		return append(out, '\n'), nil
	case 'r':
		return append(out, '\r'), nil
	case 't':
		return append(out, '\t'), nil
	case 'u':
		first, err := p.hex4()
		if err != nil {
			return nil, err
		}
		if first >= 0xdc00 && first < 0xe000 {
			return nil, errBadString
		}
		if first >= 0xd800 && first < 0xdc00 {
			if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
				return nil, errBadString
			}
			p.pos += 2
			second, err := p.hex4()
			if err != nil {
				return nil, err
			}
			if second < 0xdc00 || second >= 0xe000 {
				return nil, errBadString
			}
			first = 0x10000 + (first-0xd800)<<10 + (second - 0xdc00)
		}
		return utf8.AppendRune(out, first), nil
	}
	return nil, errBadString
}

func (p *jsonParser) hex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, errSyntax
	}
	var value rune
	for _, c := range p.data[p.pos : p.pos+4] {
		var digit rune
		switch {
		case c >= '0' && c <= '9':
			digit = rune(c - '0')
		case c >= 'a' && c <= 'f':
			digit = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			digit = rune(c-'A') + 10
		default:
			return 0, errBadString
		}
		value = value<<4 | digit
	}
	p.pos += 4
	return value, nil
}

func (p *jsonParser) number() (any, error) {
	start := p.pos
	negative := p.peek() == '-'
	if negative {
		p.pos++
	}
	switch c := p.peek(); {
	case c == '0':
		// Minus zero has no integer form of its own.
		if negative {
			return nil, errNotInt
		}
		p.pos++
	case c >= '1' && c <= '9':
		for p.peek() >= '0' && p.peek() <= '9' {
			p.pos++
		}
	default:
		return nil, errSyntax
	}
	switch p.peek() {
	case '.', 'e', 'E':
		return nil, errNotInt
	}
	value, err := strconv.ParseInt(string(p.data[start:p.pos]), 10, 64)
	if err != nil || value > MaxSafeInt || value < -MaxSafeInt {
		return nil, errIntRange
	}
	return value, nil
}

// fields reads the members of one object. The first problem is kept and every
// later read returns a zero value, so a decoder checks the error once.
type fields struct {
	object Object
	err    error
}

func (f *fields) fail() {
	if f.err == nil {
		f.err = errSchema
	}
}

func (f *fields) failWith(err error) {
	if f.err == nil && err != nil {
		f.err = err
	}
}

// open starts reading value as an object that may only carry known members.
func (f *fields) open(value any, known ...string) *fields {
	object, ok := value.(Object)
	if !ok {
		f.fail()
	}
	child := &fields{object: object, err: f.err}
members:
	for name := range object {
		for _, allowed := range known {
			if name == allowed {
				continue members
			}
		}
		child.fail()
		break
	}
	return child
}

// close hands a child's problem to its parent.
func (f *fields) close(child *fields) { f.failWith(child.err) }

func (f *fields) has(name string) bool {
	_, ok := f.object[name]
	return ok
}

// null reports an absent member or an explicit null.
func (f *fields) null(name string) bool { return f.object[name] == nil }

func (f *fields) str(name string) string {
	value, ok := f.object[name].(string)
	if !ok {
		f.fail()
	}
	return value
}

func (f *fields) boolean(name string) bool {
	value, ok := f.object[name].(bool)
	if !ok {
		f.fail()
	}
	return value
}

func (f *fields) uint(name string, max uint64) uint64 {
	value, ok := f.object[name].(int64)
	if !ok || value < 0 || uint64(value) > max {
		f.fail()
		return 0
	}
	return uint64(value)
}

// optionalUint reads an integer that may be absent or null.
func (f *fields) optionalUint(name string) *uint64 {
	if f.null(name) {
		return nil
	}
	value := f.uint(name, MaxSafeInt)
	return &value
}

func (f *fields) list(name string, limit int) []any {
	value, ok := f.object[name].([]any)
	if !ok {
		f.fail()
	}
	if len(value) > limit {
		f.fail()
		return nil
	}
	return value
}

func (f *fields) strings(name string, limit int) []string {
	items := f.list(name, limit)
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			f.fail()
			return nil
		}
		out = append(out, text)
	}
	return out
}
