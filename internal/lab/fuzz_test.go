package lab

import (
	"encoding/binary"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

func FuzzRewriteClientHello(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		for _, m := range []TLSMode{StripHybrid, StripShare, StripVersions} {
			out, changed, err := RewriteClientHello(msg, m)
			if err != nil || !changed {
				continue
			}
			// A rewritten message is well formed: its length field matches.
			if len(out) < 4 || int(out[1])<<16|int(out[2])<<8|int(out[3]) != len(out)-4 {
				t.Fatal("length field wrong")
			}
			_ = binary.BigEndian
		}
		helloGroups(append([]byte{22, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...))
		probe.SniffServer(msg)
	})
}
