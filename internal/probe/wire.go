package probe

import (
	"bytes"
	"encoding/binary"
)

// hrrRandom is the fixed ServerHello.random that marks a HelloRetryRequest:
// SHA-256 of the ASCII string "HelloRetryRequest" (RFC 8446, Section 4.1.3).
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const (
	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recApplicationData  = 23

	hsClientHello       = 1
	hsServerHello       = 2
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14

	extSupportedVersions = 43
	extKeyShare          = 51

	maxSniff = 64 << 10 // bytes of server flight we are willing to buffer
)

// ServerFlight is what the plaintext part of the server's first flight says,
// read from the wire rather than from the TLS library.
type ServerFlight struct {
	Version     uint16 // from supported_versions (TLS 1.3) or legacy_version
	CipherSuite uint16
	Group       uint16 // TLS 1.3 key_share.group, or TLS 1.2 ServerKeyExchange named curve
	HRR         bool   // the server sent a HelloRetryRequest
	HRRGroup    uint16 // the group the HelloRetryRequest asked for
	Alert       [2]byte
	HasAlert    bool // the server sent a plaintext alert
	Complete    bool // version and group are both known
	Problem     string
}

// rd is a bounds-checked big-endian reader. Once a read overruns, bad is set
// and every later read returns zero values.
type rd struct {
	b   []byte
	bad bool
}

func (r *rd) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *rd) u8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}
func (r *rd) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}
func (r *rd) vec8() []byte  { return r.take(int(r.u8())) }
func (r *rd) vec16() []byte { return r.take(int(r.u16())) }

// recordScanner reassembles TLS records from a byte stream.
type recordScanner struct{ buf []byte }

// next returns the next complete record, or ok=false if more bytes are needed.
func (s *recordScanner) next() (typ uint8, body []byte, ok bool, problem string) {
	if len(s.buf) < 5 {
		return 0, nil, false, ""
	}
	n := int(binary.BigEndian.Uint16(s.buf[3:5]))
	if n > 1<<14+2048 {
		return 0, nil, false, "record longer than TLS allows"
	}
	if len(s.buf) < 5+n {
		return 0, nil, false, ""
	}
	typ, body = s.buf[0], s.buf[5:5+n]
	s.buf = s.buf[5+n:]
	return typ, body, true, ""
}

// serverSniffer parses the server-to-client direction until the flight
// becomes encrypted.
type serverSniffer struct {
	recs      recordScanner
	hs        []byte
	encrypted bool
	stopped   bool
	seen      int
	f         ServerFlight
}

func (w *serverSniffer) stop(problem string) {
	w.stopped = true
	if problem != "" && w.f.Problem == "" {
		w.f.Problem = problem
	}
}

func (w *serverSniffer) feed(p []byte) {
	if w.stopped {
		return
	}
	w.seen += len(p)
	if w.seen > maxSniff {
		w.stop("server flight exceeds sniff limit")
		return
	}
	w.recs.buf = append(w.recs.buf, p...)
	for !w.stopped {
		typ, body, ok, problem := w.recs.next()
		if problem != "" {
			w.stop(problem)
			return
		}
		if !ok {
			return
		}
		switch typ {
		case recChangeCipherSpec:
			// TLS 1.3 sends a dummy CCS for middlebox compatibility; in TLS 1.2
			// the server's CCS means everything after it is encrypted.
			if w.f.Version != 0 && w.f.Version < 0x0304 {
				w.encrypted = true
			}
		case recAlert:
			if !w.encrypted && len(body) >= 2 && !w.f.HasAlert {
				w.f.HasAlert, w.f.Alert = true, [2]byte{body[0], body[1]}
			}
		case recHandshake:
			if !w.encrypted {
				w.hs = append(w.hs, body...)
				w.parseHandshake()
			}
		case recApplicationData:
			w.encrypted = true
		default:
			w.stop("unexpected record type")
		}
		if w.encrypted {
			w.stop("")
		}
	}
}

func (w *serverSniffer) parseHandshake() {
	for len(w.hs) >= 4 && !w.encrypted && !w.stopped {
		mt := w.hs[0]
		n := int(w.hs[1])<<16 | int(w.hs[2])<<8 | int(w.hs[3])
		if n > maxSniff {
			w.stop("handshake message too long")
			return
		}
		if len(w.hs) < 4+n {
			return
		}
		msg := w.hs[4 : 4+n]
		w.hs = w.hs[4+n:]
		switch mt {
		case hsServerHello:
			w.serverHello(msg)
		case hsServerKeyExchange:
			w.serverKeyExchange(msg)
		case hsServerHelloDone:
			w.stop("")
		}
	}
}

func (w *serverSniffer) serverHello(msg []byte) {
	r := rd{b: msg}
	version := r.u16()
	random := r.take(32)
	r.vec8()         // legacy_session_id_echo
	suite := r.u16() // cipher_suite
	r.u8()           // legacy_compression_method
	var group uint16
	if len(r.b) > 0 {
		exts := rd{b: r.vec16()}
		for len(exts.b) > 0 && !exts.bad {
			typ, data := exts.u16(), rd{b: exts.vec16()}
			switch typ {
			case extSupportedVersions:
				version = data.u16()
			case extKeyShare: // ServerHello: group + key; HelloRetryRequest: group only
				group = data.u16()
			}
		}
		r.bad = r.bad || exts.bad
	}
	if r.bad {
		w.stop("malformed ServerHello")
		return
	}
	if bytes.Equal(random, hrrRandom[:]) {
		w.f.HRR, w.f.HRRGroup = true, group
		return
	}
	w.f.Version, w.f.CipherSuite = version, suite
	if version >= 0x0304 {
		w.f.Group, w.f.Complete = group, true
		w.encrypted = true // everything after the TLS 1.3 ServerHello is encrypted
	}
}

func (w *serverSniffer) serverKeyExchange(msg []byte) {
	r := rd{b: msg}
	if curveType := r.u8(); curveType != 3 || r.bad { // 3 = named_curve (RFC 8422)
		w.stop("ServerKeyExchange without a named curve")
		return
	}
	w.f.Group, w.f.Complete = r.u16(), true
	w.stop("")
}

// clientCounter parses the client-to-server direction and counts
// ClientHello messages (two means the server sent a HelloRetryRequest).
type clientCounter struct {
	recs         recordScanner
	stopped      bool
	ClientHellos int
	HelloBytes   []int // size of each ClientHello handshake message, header included
}

func (c *clientCounter) feed(p []byte) {
	if c.stopped {
		return
	}
	c.recs.buf = append(c.recs.buf, p...)
	for {
		typ, body, ok, problem := c.recs.next()
		if problem != "" || !ok {
			if problem != "" {
				c.stopped = true
			}
			return
		}
		switch typ {
		case recHandshake:
			// A ClientHello from crypto/tls fits in one record. Requiring the
			// length to match exactly keeps an encrypted TLS 1.2 Finished
			// record from being miscounted.
			if len(body) >= 4 && body[0] == hsClientHello {
				if n := int(body[1])<<16 | int(body[2])<<8 | int(body[3]); 4+n == len(body) {
					c.ClientHellos++
					c.HelloBytes = append(c.HelloBytes, 4+n)
				}
			}
		case recApplicationData:
			c.stopped = true
			return
		}
		if c.ClientHellos >= 2 || len(c.recs.buf) > maxSniff {
			c.stopped = true
			return
		}
	}
}

// SniffServer parses the plaintext start of a server's handshake bytes as
// recorded on the wire (used by the lab's recorder).
func SniffServer(b []byte) ServerFlight {
	var w serverSniffer
	w.feed(b)
	return w.f
}
