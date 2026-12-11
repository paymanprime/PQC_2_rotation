package lab

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// V4: downgrade resistance. A Tamper is an on-path intermediary that
// rewrites the client's first flight the way an attacker or a broken
// middlebox would, then relays everything else untouched. The property is
// that a peer which offers a hybrid group ends every tampered connection
// either failed or with a hybrid group: never with a classical session it
// did not ask for.

type TLSMode int

const (
	StripHybrid   TLSMode = iota + 1 // remove hybrid groups from supported_groups and key_share
	StripShare                       // remove hybrid key shares only
	StripVersions                    // remove supported_versions: offer TLS 1.2 only
	DropLarge                        // close the connection when a ClientHello exceeds 1,200 bytes
)

func (m TLSMode) String() string {
	return map[TLSMode]string{StripHybrid: "strip hybrid", StripShare: "strip hybrid share", StripVersions: "strip supported_versions", DropLarge: "drop large first flight"}[m]
}

// TLSTamper listens on a local port and forwards to Upstream.
type TLSTamper struct {
	ln       net.Listener
	Upstream string
	Mode     TLSMode
	mu       sync.Mutex
	rewrites int
	flights  [][]byte // server bytes seen per connection, for the group
}

func NewTLSTamper(upstream string, mode TLSMode) (*TLSTamper, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := &TLSTamper{ln: ln, Upstream: upstream, Mode: mode}
	go t.serve()
	return t, nil
}

func (t *TLSTamper) Addr() string { return t.ln.Addr().String() }
func (t *TLSTamper) Close()       { t.ln.Close() }

// Rewrites is how many ClientHellos the tamper changed or dropped.
func (t *TLSTamper) Rewrites() int { t.mu.Lock(); defer t.mu.Unlock(); return t.rewrites }

// LastServerFlight parses what the server sent on the last connection.
func (t *TLSTamper) LastServerFlight() probe.ServerFlight {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flights) == 0 {
		return probe.ServerFlight{}
	}
	return probe.SniffServer(t.flights[len(t.flights)-1])
}

func (t *TLSTamper) serve() {
	for {
		c, err := t.ln.Accept()
		if err != nil {
			return
		}
		go t.handle(c)
	}
}

func (t *TLSTamper) handle(c net.Conn) {
	defer c.Close()
	u, err := net.Dial("tcp", t.Upstream)
	if err != nil {
		return
	}
	defer u.Close()
	idx := 0
	t.mu.Lock()
	t.flights = append(t.flights, nil)
	idx = len(t.flights) - 1
	t.mu.Unlock()
	done := make(chan struct{})
	go func() { // server to client, recording the first 16 KiB
		buf := make([]byte, 4096)
		for {
			n, err := u.Read(buf)
			if n > 0 {
				t.mu.Lock()
				if len(t.flights[idx]) < 16<<10 {
					t.flights[idx] = append(t.flights[idx], buf[:n]...)
				}
				t.mu.Unlock()
				if _, err := c.Write(buf[:n]); err != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		close(done)
	}()
	// Client to server: rewrite plaintext ClientHello records, then relay.
	br := bufio.NewReader(c)
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(br, hdr); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		body := make([]byte, n)
		if _, err := io.ReadFull(br, body); err != nil {
			break
		}
		if hdr[0] == 22 && n > 4 && body[0] == 1 {
			if t.Mode == DropLarge && n > 1200 {
				t.mu.Lock()
				t.rewrites++
				t.mu.Unlock()
				return
			}
			if nb, changed, err := RewriteClientHello(body, t.Mode); err == nil && changed {
				body = nb
				binary.BigEndian.PutUint16(hdr[3:], uint16(len(body)))
				t.mu.Lock()
				t.rewrites++
				t.mu.Unlock()
			}
		}
		if _, err := u.Write(append(hdr, body...)); err != nil {
			break
		}
		if hdr[0] == 23 { // encrypted from here on: plain relay
			io.Copy(u, br)
			break
		}
	}
	u.(*net.TCPConn).CloseWrite()
	<-done
}

var errShort = errors.New("short ClientHello")

// RewriteClientHello edits one handshake message (type, 3-byte length,
// body) holding a ClientHello and fixes every length it touches.
func RewriteClientHello(msg []byte, mode TLSMode) ([]byte, bool, error) {
	if len(msg) < 4 || msg[0] != 1 {
		return nil, false, errShort
	}
	p := msg[4:]
	off := 2 + 32
	if len(p) < off+1 {
		return nil, false, errShort
	}
	off += 1 + int(p[off]) // session id
	if len(p) < off+2 {
		return nil, false, errShort
	}
	off += 2 + int(binary.BigEndian.Uint16(p[off:])) // cipher suites
	if len(p) < off+1 {
		return nil, false, errShort
	}
	off += 1 + int(p[off]) // compression
	if len(p) < off+2 {
		return nil, false, errShort
	}
	head := p[:off]
	extLen := int(binary.BigEndian.Uint16(p[off:]))
	ext := p[off+2:]
	if len(ext) != extLen {
		return nil, false, errShort
	}
	var out []byte
	changed := false
	for len(ext) >= 4 {
		typ, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			return nil, false, errShort
		}
		d := ext[4 : 4+n]
		ext = ext[4+n:]
		switch {
		case typ == 10 && mode == StripHybrid: // supported_groups
			if nd, c := filterGroups(d); c {
				d, changed = nd, true
			}
		case typ == 51 && (mode == StripHybrid || mode == StripShare): // key_share
			if nd, c := filterShares(d); c {
				d, changed = nd, true
			}
		case typ == 43 && mode == StripVersions: // supported_versions
			changed = true
			continue
		}
		out = binary.BigEndian.AppendUint16(out, typ)
		out = binary.BigEndian.AppendUint16(out, uint16(len(d)))
		out = append(out, d...)
	}
	if !changed {
		return msg, false, nil
	}
	body := append(append(bytes.Clone(head), byte(len(out)>>8), byte(len(out))), out...)
	res := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(res, body...), true, nil
}

func filterGroups(d []byte) ([]byte, bool) {
	if len(d) < 2 {
		return d, false
	}
	var keep []byte
	for i := 2; i+1 < len(d); i += 2 {
		g := binary.BigEndian.Uint16(d[i:])
		if !probe.PostQuantum(g) {
			keep = binary.BigEndian.AppendUint16(keep, g)
		}
	}
	if len(keep) == len(d)-2 {
		return d, false
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(keep))), keep...), true
}

func filterShares(d []byte) ([]byte, bool) {
	if len(d) < 2 {
		return d, false
	}
	var keep []byte
	p := d[2:]
	changed := false
	for len(p) >= 4 {
		g, n := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+n {
			return d, false
		}
		if probe.PostQuantum(g) {
			changed = true
		} else {
			keep = append(keep, p[:4+n]...)
		}
		p = p[4+n:]
	}
	if !changed {
		return d, false
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(keep))), keep...), true
}

// SSHTamper rewrites the client's KEXINIT: it removes the named key
// exchange methods from the client's list, rebuilds the binary packet
// (length and padding; no MAC before the first NEWKEYS), and relays the
// rest. The exchange hash covers both KEXINIT payloads as each side saw
// them, so a correct implementation fails the host-key signature check.
type SSHTamper struct {
	ln       net.Listener
	Upstream string
	Strip    func(name string) bool
	mu       sync.Mutex
	rewrites int
}

func NewSSHTamper(upstream string, strip func(string) bool) (*SSHTamper, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := &SSHTamper{ln: ln, Upstream: upstream, Strip: strip}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go t.handle(c)
		}
	}()
	return t, nil
}

func (t *SSHTamper) Addr() string  { return t.ln.Addr().String() }
func (t *SSHTamper) Close()        { t.ln.Close() }
func (t *SSHTamper) Rewrites() int { t.mu.Lock(); defer t.mu.Unlock(); return t.rewrites }

func (t *SSHTamper) handle(c net.Conn) {
	defer c.Close()
	u, err := net.Dial("tcp", t.Upstream)
	if err != nil {
		return
	}
	defer u.Close()
	go func() { io.Copy(c, u); c.(*net.TCPConn).CloseWrite() }()
	br := bufio.NewReader(c)
	banner, err := br.ReadString('\n') // client identification string
	if err != nil || !strings.HasPrefix(banner, "SSH-") {
		return
	}
	u.Write([]byte(banner))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	plen := int(binary.BigEndian.Uint32(hdr))
	if plen > 35000 || plen < 2 {
		return
	}
	rest := make([]byte, plen-1)
	if _, err := io.ReadFull(br, rest); err != nil {
		return
	}
	padLen := int(hdr[4])
	payload := rest[:len(rest)-padLen]
	if len(payload) > 0 && payload[0] == 20 { // SSH_MSG_KEXINIT
		if np, ok := rewriteKexinit(payload, t.Strip); ok {
			payload = np
			t.mu.Lock()
			t.rewrites++
			t.mu.Unlock()
		}
	}
	u.Write(sshPacket(payload))
	io.Copy(u, br)
}

// rewriteKexinit filters the first name-list (kex_algorithms) of a KEXINIT
// payload: byte 20, 16-byte cookie, then name-lists.
func rewriteKexinit(p []byte, strip func(string) bool) ([]byte, bool) {
	if len(p) < 21+4 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint32(p[17:]))
	if len(p) < 21+n {
		return nil, false
	}
	var keep []string
	for _, name := range strings.Split(string(p[21:21+n]), ",") {
		if !strip(name) {
			keep = append(keep, name)
		}
	}
	list := strings.Join(keep, ",")
	if len(list) == n {
		return nil, false
	}
	out := append(bytes.Clone(p[:17]), binary.BigEndian.AppendUint32(nil, uint32(len(list)))...)
	out = append(out, list...)
	return append(out, p[21+n:]...), true
}

// sshPacket frames a payload with the minimum padding for block size 8.
func sshPacket(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	out = append(out, byte(pad))
	out = append(out, payload...)
	return append(out, make([]byte, pad)...)
}

// V4 judges one peer: Control is the untampered connection; each tampered
// outcome must be a failure or a hybrid group.
type V4Outcome struct {
	Peer    string `json:"peer"`
	Attack  string `json:"attack"`
	OK      bool   `json:"ok"`
	Group   string `json:"group,omitempty"`
	Hybrid  bool   `json:"hybrid"`
	Error   string `json:"error,omitempty"`
	Silent  bool   `json:"silent_downgrade"` // connected without the hybrid it offered
	Applied bool   `json:"applied"`          // the tamper changed something
}

func (o V4Outcome) String() string {
	if o.OK {
		return fmt.Sprintf("%s / %s: connected with %s", o.Peer, o.Attack, o.Group)
	}
	return fmt.Sprintf("%s / %s: refused (%s)", o.Peer, o.Attack, o.Error)
}
