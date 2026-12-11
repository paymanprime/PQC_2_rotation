package lab

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SSHServerInfo is what an SSH server says before any authentication: its
// identification string and the key-exchange algorithms in its KEXINIT.
type SSHServerInfo struct {
	Banner  string   `json:"banner"`
	Kex     []string `json:"kex"`
	HostKey []string `json:"host_key"`
}

// ReadSSHKexinit connects, exchanges identification strings and reads the
// server's SSH_MSG_KEXINIT (RFC 4253, Section 7.1), which travels in clear.
// It then closes the connection; no key exchange takes place.
func ReadSSHKexinit(ctx context.Context, addr string) (SSHServerInfo, error) {
	var info SSHServerInfo
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return info, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	for i := 0; i < 20; i++ { // servers may send lines before the banner
		line, err := br.ReadString('\n')
		if err != nil {
			return info, err
		}
		if strings.HasPrefix(line, "SSH-") {
			info.Banner = strings.TrimRight(line, "\r\n")
			break
		}
	}
	if info.Banner == "" {
		return info, fmt.Errorf("no SSH identification string")
	}
	io.WriteString(c, "SSH-2.0-RotationAutopilotLab_1.0\r\n")
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return info, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 2 || n > 35000 {
		return info, fmt.Errorf("bad packet length %d", n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return info, err
	}
	payload := body[:len(body)-int(hdr[4])]
	if len(payload) < 17 || payload[0] != 20 {
		return info, fmt.Errorf("first packet is not KEXINIT")
	}
	p := payload[17:]
	lists := make([][]string, 0, 10)
	for i := 0; i < 10 && len(p) >= 4; i++ {
		l := binary.BigEndian.Uint32(p)
		if int(l) > len(p)-4 {
			return info, fmt.Errorf("bad name-list")
		}
		s := string(p[4 : 4+l])
		var names []string
		if s != "" {
			names = strings.Split(s, ",")
		}
		lists = append(lists, names)
		p = p[4+l:]
	}
	if len(lists) < 2 {
		return info, fmt.Errorf("short KEXINIT")
	}
	info.Kex, info.HostKey = lists[0], lists[1]
	// OpenSSH adds pseudo-algorithms for extension negotiation; they are not key exchanges.
	var kex []string
	for _, k := range info.Kex {
		if !strings.HasPrefix(k, "ext-info-") && !strings.HasPrefix(k, "kex-strict-") {
			kex = append(kex, k)
		}
	}
	info.Kex = kex
	return info, nil
}

// SSHPeer is the OpenSSH client from a given build, offering a set of
// key-exchange algorithms (empty: its default). It reads the negotiated
// algorithm from the client's debug output; authentication is not attempted
// beyond the point where key exchange is done.
type SSHPeer struct {
	Label string
	Bin   string // ssh
	Kex   string
}

var (
	reKex     = regexp.MustCompile(`kex: algorithm: (\S+)`)
	reHostKey = regexp.MustCompile(`kex: host key algorithm: (\S+)`)
	reCipher  = regexp.MustCompile(`kex: (server->client|client->server) cipher: (\S+) MAC: (\S+) compression: (\S+)`)
)

type SSHResult struct {
	OK      bool   `json:"ok"`
	Kex     string `json:"kex,omitempty"`
	HostKey string `json:"host_key,omitempty"`
	Ciphers string `json:"ciphers,omitempty"` // both directions: cipher, MAC, compression
	Err     string `json:"error,omitempty"`
}

func (p SSHPeer) Connect(ctx context.Context, addr string) SSHResult {
	host, port, _ := net.SplitHostPort(addr)
	args := []string{"-vv", "-p", port, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=5", "-o", "PreferredAuthentications=none"}
	if p.Kex != "" {
		args = append(args, "-o", "KexAlgorithms="+p.Kex)
	}
	args = append(args, "lab@"+host, "true")
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, p.Bin, args...).CombinedOutput()
	s := string(out)
	r := SSHResult{}
	if m := reKex.FindStringSubmatch(s); m != nil {
		r.Kex = m[1]
	}
	if m := reHostKey.FindStringSubmatch(s); m != nil {
		r.HostKey = m[1]
	}
	var cs []string
	for _, m := range reCipher.FindAllStringSubmatch(s, -1) {
		cs = append(cs, m[1]+" "+m[2]+" "+m[3]+" "+m[4])
	}
	r.Ciphers = strings.Join(cs, "; ")
	// Key exchange finished if the client got as far as authentication.
	r.OK = r.Kex != "" && (strings.Contains(s, "SSH2_MSG_NEWKEYS received") || strings.Contains(s, "Authentications that can continue"))
	if !r.OK {
		r.Err = lastLine(s)
	}
	return r
}

// SSHVersionOf returns "9.6" from a banner, for reports.
func SSHVersionOf(banner string) string {
	m := regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`).FindStringSubmatch(banner)
	if m == nil {
		return ""
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return fmt.Sprintf("%d.%d", a, b)
}
