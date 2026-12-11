package logtap

import "testing"

func FuzzTaps(f *testing.F) {
	f.Add(`$remote_addr "$http_user_agent" $ssl_curve`, `1.2.3.4 "Go-http-client/1.1" X25519`)
	f.Fuzz(func(t *testing.T, format, line string) {
		if fm, err := CompileFormat(format); err == nil {
			fm.Parse(line)
		}
		ParseALB(line)
		tl := NewTally()
		NginxErrors([]string{line}, tl)
		SSHD([]string{line}, tl)
		ALBConnections([]string{line}, tl)
	})
}
