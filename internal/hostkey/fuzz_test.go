package hostkey

import (
	"testing"
	"time"
)

func FuzzHostKey(f *testing.F) {
	f.Add("HostKey /a\nHostKey /b\nMatch User x\n", "/c", "Apr  3 11:00:00 h sshd[1]: Accepted password for a from 1.2.3.4 port 1 ssh2")
	f.Fuzz(func(t *testing.T, cfg, key, log string) {
		if s, err := AddHostKey(cfg, key); err == nil {
			RemoveHostKey(s, key)
		}
		ParseAccepted([]string{log}, 2027, time.Time{})
	})
}
