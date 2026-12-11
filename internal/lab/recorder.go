// Package lab runs a key-exchange change against independent TLS and SSH
// implementations and checks the properties of the 5 December plan: V2 (the
// target group is negotiated), V3 (every peer that connected before still
// connects), V5 (nothing else changes) and V6 (no extra round trip, first
// flight within budget), plus V8 (the rolled-back server behaves as the
// baseline). The recorder reads every handshake from the wire, so a result
// does not depend on what a peer library chooses to report.
package lab

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

type chunk struct {
	toServer bool
	b        []byte
}

// Recording is one handshake as seen between a peer and a server.
type Recording struct {
	ClientHellos     int      `json:"client_hellos"`
	Offered          []uint16 `json:"offered"`    // supported_groups in the first ClientHello
	KeyShares        []uint16 `json:"key_shares"` // key shares in the first ClientHello
	Version          uint16   `json:"version"`
	Cipher           uint16   `json:"cipher"`
	Group            uint16   `json:"group"`
	HRR              bool     `json:"hrr"`
	FirstFlightBytes int      `json:"server_first_flight_bytes"` // server bytes answering the last ClientHello
	RoundTrips       int      `json:"round_trips"`
	ServerAlert      bool     `json:"server_alert"`
}

// Recorder is a TCP proxy for one handshake at a time.
type Recorder struct {
	Upstream string
	ln       net.Listener
	mu       sync.Mutex
	log      []chunk
	done     chan struct{}
}

// NewRecorder listens on loopback in front of upstream.
func NewRecorder(upstream string) (*Recorder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &Recorder{Upstream: upstream, ln: ln}, nil
}

func (r *Recorder) Addr() string { return r.ln.Addr().String() }
func (r *Recorder) Close()       { r.ln.Close() }

// Arm prepares to record the next connection.
func (r *Recorder) Arm(ctx context.Context) {
	r.mu.Lock()
	r.log = nil
	r.mu.Unlock()
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.DialTimeout("tcp", r.Upstream, 5*time.Second)
		if err != nil {
			c.Close()
			return
		}
		deadline := time.Now().Add(15 * time.Second)
		c.SetDeadline(deadline)
		u.SetDeadline(deadline)
		var wg sync.WaitGroup
		pipe := func(dst, src net.Conn, toServer bool) {
			defer wg.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					r.mu.Lock()
					r.log = append(r.log, chunk{toServer, append([]byte(nil), buf[:n]...)})
					r.mu.Unlock()
					dst.Write(buf[:n])
				}
				if err != nil {
					if tc, ok := dst.(*net.TCPConn); ok {
						tc.CloseWrite()
					}
					return
				}
			}
		}
		wg.Add(2)
		go pipe(u, c, true)
		go pipe(c, u, false)
		wg.Wait()
		c.Close()
		u.Close()
	}()
}

// Wait returns the recording once the connection has closed.
func (r *Recorder) Wait() Recording {
	select {
	case <-r.done:
	case <-time.After(20 * time.Second):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return analyse(r.log)
}

// analyse reads the client's ClientHellos and the server's plaintext
// handshake from the chunk log, and measures the server's answer to the
// last ClientHello: the run of server bytes that follows it.
func analyse(log []chunk) Recording {
	var rec Recording
	var cli, srv []byte
	lastHelloChunk := -1
	for i, c := range log {
		if c.toServer {
			before := countHellos(cli)
			cli = append(cli, c.b...)
			if countHellos(cli) > before {
				lastHelloChunk = i
			}
		} else {
			srv = append(srv, c.b...)
		}
	}
	rec.ClientHellos = countHellos(cli)
	rec.Offered, rec.KeyShares = helloGroups(cli)
	f := probe.SniffServer(srv)
	rec.Version, rec.Cipher, rec.Group, rec.HRR, rec.ServerAlert = f.Version, f.CipherSuite, f.Group, f.HRR, f.HasAlert
	if lastHelloChunk >= 0 {
		for _, c := range log[lastHelloChunk+1:] {
			if c.toServer {
				break
			}
			rec.FirstFlightBytes += len(c.b)
		}
	}
	rec.RoundTrips = rec.ClientHellos
	if rec.Version != 0 && rec.Version < 0x0304 {
		rec.RoundTrips++
	}
	return rec
}

// records walks TLS records of type handshake and returns their payloads.
func handshakeMessages(b []byte) [][]byte {
	var hs []byte
	for len(b) >= 5 {
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+n {
			break
		}
		if b[0] == 22 {
			hs = append(hs, b[5:5+n]...)
		} else if b[0] != 20 { // stop at encrypted or alert records
			break
		}
		b = b[5+n:]
	}
	var msgs [][]byte
	for len(hs) >= 4 {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+n {
			break
		}
		msgs = append(msgs, hs[:4+n])
		hs = hs[4+n:]
	}
	return msgs
}

func countHellos(b []byte) int {
	n := 0
	for _, m := range handshakeMessages(b) {
		if m[0] == 1 {
			n++
		}
	}
	return n
}

// helloGroups reads supported_groups and key_share from the first ClientHello.
func helloGroups(b []byte) (offered, shares []uint16) {
	for _, m := range handshakeMessages(b) {
		if m[0] != 1 {
			continue
		}
		p := m[4:]
		if len(p) < 35 {
			return
		}
		p = p[34:] // version, random
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return
		}
		p = p[1+int(p[0]):] // session id
		if len(p) < 2 {
			return
		}
		cs := int(binary.BigEndian.Uint16(p))
		if len(p) < 2+cs+1 {
			return
		}
		p = p[2+cs:]
		if len(p) < 1+int(p[0]) {
			return
		}
		p = p[1+int(p[0]):] // compression
		if len(p) < 2 {
			return
		}
		ext := p[2:]
		for len(ext) >= 4 {
			typ, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
			if len(ext) < 4+n {
				return
			}
			d := ext[4 : 4+n]
			switch typ {
			case 10:
				if len(d) >= 2 {
					l := int(binary.BigEndian.Uint16(d))
					for i := 2; i+1 < 2+l && i+1 < len(d); i += 2 {
						offered = append(offered, binary.BigEndian.Uint16(d[i:]))
					}
				}
			case 51:
				if len(d) >= 2 {
					ks := d[2:]
					for len(ks) >= 4 {
						g, kl := binary.BigEndian.Uint16(ks), int(binary.BigEndian.Uint16(ks[2:]))
						shares = append(shares, g)
						if len(ks) < 4+kl {
							break
						}
						ks = ks[4+kl:]
					}
				}
			}
			ext = ext[4+n:]
		}
		return
	}
	return
}

var _ = io.EOF
