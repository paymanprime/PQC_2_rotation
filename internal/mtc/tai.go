package mtc

// Trust anchor IDs (draft-ietf-tls-trust-anchor-ids-06): short relative
// OIDs under 1.3.6.1.4.1 that let a TLS client say which roots, MTC logs or
// landmarks it trusts, so the server can pick a certificate it will accept.
// Stage 6 uses them to serve a landmark-relative MTC only to clients that
// signal the landmark, and the standalone MTC or the classical chain to
// everyone else.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// TAID is a trust anchor ID in binary form: the contents octets of a
// RELATIVE-OID, at most 32 bytes.
type TAID []byte

func encodeArc(v uint64) []byte {
	var b []byte
	b = append(b, byte(v&0x7f))
	for v >>= 7; v > 0; v >>= 7 {
		b = append([]byte{byte(v&0x7f) | 0x80}, b...)
	}
	return b
}

// ParseTAID reads the dotted-decimal text form, e.g. "32473.1".
func ParseTAID(s string) (TAID, error) {
	var out TAID
	for _, p := range strings.Split(s, ".") {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("mtc: trust anchor ID %q: %v", s, err)
		}
		out = append(out, encodeArc(v)...)
	}
	if len(out) == 0 || len(out) > 32 {
		return nil, fmt.Errorf("mtc: trust anchor ID %q: length %d", s, len(out))
	}
	return out, nil
}

func (t TAID) Arcs() ([]uint64, error) {
	var arcs []uint64
	var v uint64
	for i, c := range t {
		if v == 0 && c == 0x80 {
			return nil, errors.New("mtc: non-minimal arc")
		}
		if v > math.MaxUint64>>7 {
			return nil, errors.New("mtc: arc overflow")
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			arcs = append(arcs, v)
			v = 0
		} else if i == len(t)-1 {
			return nil, errors.New("mtc: truncated arc")
		}
	}
	if len(arcs) == 0 {
		return nil, errors.New("mtc: empty trust anchor ID")
	}
	return arcs, nil
}

func (t TAID) String() string {
	arcs, err := t.Arcs()
	if err != nil {
		return "invalid"
	}
	s := make([]string, len(arcs))
	for i, a := range arcs {
		s[i] = strconv.FormatUint(a, 10)
	}
	return strings.Join(s, ".")
}

// Child appends arcs: a log ID is {caID 0 N}, a landmark {caID 1 N L}, a
// landmark group {caID 2 N L}.
func (t TAID) Child(arcs ...uint64) TAID {
	out := append(TAID{}, t...)
	for _, a := range arcs {
		out = append(out, encodeArc(a)...)
	}
	return out
}

// Origin is the text a cosignature names: "oid/1.3.6.1.4.1." + the ID.
func (t TAID) Origin() string { return "oid/1.3.6.1.4.1." + t.String() }

const infinity = math.MaxUint64

type span struct{ min, max uint64 }

// Pattern is a trust anchor group pattern, e.g. 32473.{123-456}.{789-}.
type Pattern []span

func ParsePattern(s string) (Pattern, error) {
	var p Pattern
	for _, c := range strings.Split(s, ".") {
		if strings.HasPrefix(c, "{") && strings.HasSuffix(c, "}") {
			lo, hi, ok := strings.Cut(c[1:len(c)-1], "-")
			if !ok {
				return nil, fmt.Errorf("mtc: pattern component %q", c)
			}
			a, err := strconv.ParseUint(lo, 10, 64)
			if err != nil {
				return nil, err
			}
			b := uint64(infinity)
			if hi != "" {
				if b, err = strconv.ParseUint(hi, 10, 64); err != nil {
					return nil, err
				}
			}
			p = append(p, span{a, b})
			continue
		}
		v, err := strconv.ParseUint(c, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("mtc: pattern component %q", c)
		}
		p = append(p, span{v, v})
	}
	return p, nil
}

func (p Pattern) String() string {
	var s []string
	for _, r := range p {
		switch {
		case r.min == r.max:
			s = append(s, strconv.FormatUint(r.min, 10))
		case r.max == infinity:
			s = append(s, "{"+strconv.FormatUint(r.min, 10)+"-}")
		default:
			s = append(s, fmt.Sprintf("{%d-%d}", r.min, r.max))
		}
	}
	return strings.Join(s, ".")
}

// Binary: min and max of each component, base-128; infinity is 0x80.
func (p Pattern) Binary() []byte {
	var b []byte
	for _, r := range p {
		b = append(b, encodeArc(r.min)...)
		if r.max == infinity {
			b = append(b, 0x80)
		} else {
			b = append(b, encodeArc(r.max)...)
		}
	}
	return b
}

func parsePatternBinary(b []byte) (Pattern, error) {
	var vals []uint64
	var v uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		if v == 0 && c == 0x80 {
			vals = append(vals, infinity)
			continue
		}
		if v > math.MaxUint64>>7 {
			return nil, errors.New("mtc: pattern value overflows 64 bits")
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			if v == infinity {
				return nil, errors.New("mtc: pattern value collides with infinity")
			}
			vals = append(vals, v)
			v = 0
		} else if i == len(b)-1 {
			return nil, errors.New("mtc: truncated pattern")
		}
	}
	if len(vals)%2 != 0 || len(vals) == 0 {
		return nil, errors.New("mtc: pattern needs min/max pairs")
	}
	var p Pattern
	for i := 0; i < len(vals); i += 2 {
		if vals[i] == infinity || vals[i] > vals[i+1] {
			return nil, errors.New("mtc: bad pattern range")
		}
		p = append(p, span{vals[i], vals[i+1]})
	}
	return p, nil
}

func (p Pattern) Contains(t TAID) bool {
	arcs, err := t.Arcs()
	if err != nil || len(arcs) != len(p) {
		return false
	}
	for i, a := range arcs {
		if a < p[i].min || a > p[i].max {
			return false
		}
	}
	return true
}

// Properties is a CertificatePropertyList, as delivered by ACME with the
// application/pem-certificate-chain-with-properties media type.
type Properties struct {
	ID          TAID
	Groups      []Pattern
	Negotiation bool       // trust_anchor_negotiation: serve only when the client asks
	Other       []Property // types this code does not know, kept and passed on unchanged
}

type Property struct {
	Type uint16
	Data []byte
}

func ParseProperties(b []byte) (Properties, error) {
	var p Properties
	r := &reader{b: b}
	list := &reader{b: r.vec(2)}
	if r.err != nil || len(r.b) != 0 {
		return p, errors.New("mtc: property list framing")
	}
	last := -1
	for len(list.b) > 0 {
		typ := int(list.uint(2))
		data := list.vec(2)
		if list.err != nil {
			return p, list.err
		}
		if typ <= last {
			return p, errors.New("mtc: properties not sorted or repeated")
		}
		last = typ
		switch typ {
		case 0:
			if len(data) == 0 || len(data) > 32 {
				return p, errors.New("mtc: trust_anchor_id length")
			}
			p.ID = TAID(data)
			if _, err := p.ID.Arcs(); err != nil {
				return p, err
			}
		case 1:
			g := &reader{b: data}
			pl := &reader{b: g.vec(2)}
			if g.err != nil || len(g.b) != 0 || len(pl.b) == 0 {
				return p, errors.New("mtc: trust_anchor_groups framing")
			}
			for len(pl.b) > 0 {
				raw := pl.vec(1)
				if pl.err != nil {
					return p, pl.err
				}
				pat, err := parsePatternBinary(raw)
				if err != nil {
					return p, err
				}
				p.Groups = append(p.Groups, pat)
			}
		case 2:
			if len(data) != 0 {
				return p, errors.New("mtc: trust_anchor_negotiation carries data")
			}
			p.Negotiation = true
		default:
			p.Other = append(p.Other, Property{uint16(typ), append([]byte{}, data...)})
		}
	}
	return p, nil
}

func (p Properties) Marshal() []byte {
	var list []byte
	add := func(t uint16, d []byte) {
		list = binary.BigEndian.AppendUint16(list, t)
		list = append(binary.BigEndian.AppendUint16(list, uint16(len(d))), d...)
	}
	if p.ID != nil {
		add(0, p.ID)
	}
	if len(p.Groups) > 0 {
		var pl []byte
		for _, g := range p.Groups {
			b := g.Binary()
			pl = append(append(pl, byte(len(b))), b...)
		}
		add(1, append(binary.BigEndian.AppendUint16(nil, uint16(len(pl))), pl...))
	}
	if p.Negotiation {
		add(2, nil)
	}
	for _, o := range p.Other { // parsed in type order, all above 2
		add(o.Type, o.Data)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
}

// Path is one certification path the server can present.
type Path struct {
	Name  string
	Props Properties
	Chain [][]byte // DER, leaf first
}

func (p Path) matches(req []TAID) bool {
	for _, r := range req {
		if p.Props.ID != nil && string(r) == string(p.Props.ID) {
			return true
		}
		for _, g := range p.Props.Groups {
			if g.Contains(r) {
				return true
			}
		}
	}
	return false
}

// Select picks the path to present. requested is nil when the client sent
// no trust_anchors extension. A path marked for negotiation is never a
// fallback; among matching paths the first listed wins, so callers list a
// landmark-relative MTC before its standalone twin. strict reports that an
// empty trust_anchors extension goes in the Certificate message.
func Select(paths []Path, requested []TAID) (chosen Path, strict bool, ok bool) {
	if requested != nil {
		for _, p := range paths {
			if p.matches(requested) {
				return p, true, true
			}
		}
	}
	for _, p := range paths {
		if !p.Props.Negotiation {
			return p, false, true
		}
	}
	return Path{}, false, false
}

// RequestedTrustAnchors reads the trust_anchors extension from a TLS 1.3
// ClientHello handshake message. The codepoint is still to be assigned by
// IANA, so it is a parameter. present is false when the extension is absent.
func RequestedTrustAnchors(hello []byte, codepoint uint16) (ids []TAID, present bool, err error) {
	r := &reader{b: hello}
	if r.uint(1) != 1 {
		return nil, false, errors.New("mtc: not a ClientHello")
	}
	body := &reader{b: r.take(int(r.uint(3)))}
	body.take(2 + 32) // legacy_version, random
	body.vec(1)       // legacy_session_id
	body.vec(2)       // cipher_suites
	body.vec(1)       // legacy_compression_methods
	exts := &reader{b: body.vec(2)}
	if r.err != nil || body.err != nil {
		return nil, false, errors.New("mtc: malformed ClientHello")
	}
	for len(exts.b) > 0 {
		typ := uint16(exts.uint(2))
		data := exts.vec(2)
		if exts.err != nil {
			return nil, false, exts.err
		}
		if typ != codepoint {
			continue
		}
		list := &reader{b: (&reader{b: data}).vec(2)}
		ids = []TAID{}
		for len(list.b) > 0 {
			id := list.vec(1)
			if list.err != nil || len(id) == 0 || len(id) > 32 {
				return nil, true, errors.New("mtc: malformed trust_anchors")
			}
			ids = append(ids, TAID(id))
		}
		return ids, true, nil
	}
	return nil, false, nil
}
