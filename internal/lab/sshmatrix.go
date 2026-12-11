package lab

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SSHWire is one SSH connection as the recorder saw it, up to the point
// where both sides switch to encryption (SSH_MSG_NEWKEYS): until then every
// packet travels in clear (RFC 4253, Section 6).
type SSHWire struct {
	Offered        []string `json:"offered"`          // key exchange algorithms in the client's KEXINIT
	ServerKex      []string `json:"server_kex"`       // and in the server's
	ServerKexBytes int      `json:"server_kex_bytes"` // server bytes from its banner to its NEWKEYS, inclusive
	KexInits       int      `json:"kex_inits"`        // client key-exchange messages (types 30-49) before NEWKEYS
}

// sshPackets returns the clear-text packets of one direction: the
// identification line is skipped, then packets are read until NEWKEYS.
func sshPackets(b []byte) (payloads [][]byte, bytesToNewKeys int) {
	i := 0
	for i < len(b) { // lines before and including the identification string
		j := slices.Index(b[i:], '\n')
		if j < 0 {
			return nil, 0
		}
		line := string(b[i : i+j])
		i += j + 1
		if strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	for i+5 <= len(b) {
		n := int(binary.BigEndian.Uint32(b[i:]))
		pad := int(b[i+4])
		if n < 2 || n > 35000 || i+4+n > len(b) || pad >= n {
			break
		}
		payload := b[i+5 : i+4+n-pad]
		i += 4 + n
		payloads = append(payloads, payload)
		if len(payload) > 0 && payload[0] == 21 { // SSH_MSG_NEWKEYS
			return payloads, i
		}
	}
	return payloads, i
}

func kexinitList(payload []byte) []string {
	if len(payload) < 21 || payload[0] != 20 {
		return nil
	}
	p := payload[17:]
	l := int(binary.BigEndian.Uint32(p))
	if l > len(p)-4 {
		return nil
	}
	var out []string
	for _, k := range strings.Split(string(p[4:4+l]), ",") {
		if k != "" && !strings.HasPrefix(k, "ext-info-") && !strings.HasPrefix(k, "kex-strict-") {
			out = append(out, k)
		}
	}
	return out
}

func analyseSSH(log []chunk) SSHWire {
	var cli, srv []byte
	for _, c := range log {
		if c.toServer {
			cli = append(cli, c.b...)
		} else {
			srv = append(srv, c.b...)
		}
	}
	var w SSHWire
	cp, _ := sshPackets(cli)
	for _, p := range cp {
		switch {
		case len(p) > 0 && p[0] == 20 && w.Offered == nil:
			w.Offered = kexinitList(p)
		case len(p) > 0 && p[0] >= 30 && p[0] <= 49:
			w.KexInits++
		}
	}
	sp, n := sshPackets(srv)
	w.ServerKexBytes = n
	for _, p := range sp {
		if len(p) > 0 && p[0] == 20 {
			w.ServerKex = kexinitList(p)
			break
		}
	}
	return w
}

// WaitSSH returns the SSH recording once the connection has closed.
func (r *Recorder) WaitSSH() SSHWire {
	select {
	case <-r.done:
	case <-time.After(20 * time.Second):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return analyseSSH(r.log)
}

// SSHOutcome is one SSH peer against one server.
type SSHOutcome struct {
	Peer   string    `json:"peer"`
	Result SSHResult `json:"result"`
	Wire   SSHWire   `json:"wire"`
}

// SSHMatrix is every peer against every role.
type SSHMatrix map[string][]SSHOutcome

// RunSSH connects every peer to every role through a recorder.
func RunSSH(ctx context.Context, roles map[string]string, peers []SSHPeer) (SSHMatrix, error) {
	m := SSHMatrix{}
	for _, role := range []string{"baseline", "candidate", "rollback"} {
		addr, ok := roles[role]
		if !ok {
			continue
		}
		rec, err := NewRecorder(addr)
		if err != nil {
			return nil, err
		}
		for _, p := range peers {
			rec.Arm(ctx)
			res := p.Connect(ctx, rec.Addr())
			m[role] = append(m[role], SSHOutcome{Peer: p.Label, Result: res, Wire: rec.WaitSSH()})
		}
		rec.Close()
	}
	return m, nil
}

// SSHPostQuantum lists the hybrid key exchanges OpenSSH offers.
var SSHPostQuantum = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

func sshPQ(names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(SSHPostQuantum, n) })
}

// CheckSSH evaluates V2, V3, V5, V6 and V8 for SSH, read the same way as
// for TLS: V2, every peer that offers a hybrid negotiates one with the
// candidate (and at least one does); V3, every peer that completed key
// exchange with the baseline completes it with the candidate; V5, the host
// key algorithm and the ciphers do not change; V6, no extra key-exchange
// message and the server's clear-text flight within budget; V8, after the
// rollback every peer negotiates what it did with the baseline.
func CheckSSH(m SSHMatrix, maxServerBytes int, dropped []string) []Property {
	base, cand, back := m["baseline"], m["candidate"], m["rollback"]
	v2 := Property{ID: "V2 negotiates the target"}
	v3 := Property{ID: "V3 preserves compatibility"}
	v5 := Property{ID: "V5 changes nothing else"}
	v6 := Property{ID: "V6 stays within budget"}
	capable := 0
	for i, c := range cand {
		p := c.Peer
		if sshPQ(c.Wire.Offered) {
			capable++
			if !c.Result.OK || !slices.Contains(SSHPostQuantum, c.Result.Kex) {
				v2.Failures = append(v2.Failures, fmt.Sprintf("%s: negotiated %q", p, c.Result.Kex))
			}
		}
		if i >= len(base) {
			continue
		}
		b := base[i]
		if b.Result.OK && !c.Result.OK && !slices.Contains(dropped, p) {
			v3.Failures = append(v3.Failures, fmt.Sprintf("%s: completed key exchange with the baseline, not with the candidate (%s)", p, c.Result.Err))
		}
		if b.Result.OK && c.Result.OK {
			if b.Result.HostKey != c.Result.HostKey || b.Result.Ciphers != c.Result.Ciphers {
				v5.Failures = append(v5.Failures, fmt.Sprintf("%s: %s / %s -> %s / %s", p, b.Result.HostKey, b.Result.Ciphers, c.Result.HostKey, c.Result.Ciphers))
			}
			if c.Wire.KexInits > b.Wire.KexInits {
				v6.Failures = append(v6.Failures, fmt.Sprintf("%s: %d key-exchange messages, %d before", p, c.Wire.KexInits, b.Wire.KexInits))
			}
		}
		if maxServerBytes > 0 && c.Wire.ServerKexBytes > maxServerBytes {
			v6.Failures = append(v6.Failures, fmt.Sprintf("%s: server sent %d bytes before encryption", p, c.Wire.ServerKexBytes))
		}
	}
	v8 := Property{ID: "V8 rolls back exactly"}
	for i, r := range back {
		if i < len(base) && (r.Result.OK != base[i].Result.OK || r.Result.Kex != base[i].Result.Kex) {
			v8.Failures = append(v8.Failures, fmt.Sprintf("%s: %q after rollback, %q before", r.Peer, r.Result.Kex, base[i].Result.Kex))
		}
	}
	out := []Property{v2, v3, v5, v6}
	if len(back) > 0 {
		out = append(out, v8)
	}
	for i := range out {
		out[i].Pass = len(out[i].Failures) == 0
		switch {
		case out[i].Pass && out[i].ID == v2.ID:
			out[i].Detail = fmt.Sprintf("%d of %d hybrid-capable peers negotiated a hybrid key exchange", capable, capable)
			if capable == 0 {
				out[i].Pass, out[i].Detail = false, "no peer offered a hybrid key exchange: the matrix cannot show V2"
			}
		case out[i].Pass:
			out[i].Detail = fmt.Sprintf("all %d peers", len(cand))
		default:
			out[i].Detail = fmt.Sprintf("%d peers fail", len(out[i].Failures))
		}
	}
	return out
}
