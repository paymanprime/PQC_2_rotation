package lab

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// Launchers for HAProxy and Apache, the two other servers that hand a
// group list to OpenSSL as text (S2.7b). Each serves one TLS listener with
// the lab's certificate and the given list, in the foreground, as nginx
// does in servers.go.

func haproxyConf(dir string, p *PKI, port int, curves string) (string, error) {
	both := filepath.Join(dir, "site.pem")
	c, err := os.ReadFile(p.CertFile)
	if err != nil {
		return "", err
	}
	k, err := os.ReadFile(p.KeyFile)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(both, append(c, k...), 0o600); err != nil {
		return "", err
	}
	opt := ""
	if curves != "" {
		opt = " curves " + curves
	}
	conf := fmt.Sprintf(`global
  ssl-default-bind-options ssl-min-ver TLSv1.2
defaults
  mode http
  timeout connect 2s
  timeout client 5s
  timeout server 5s
frontend lab
  bind 127.0.0.1:%d ssl crt %s%s
  http-request return status 204
`, port, both, opt)
	path := filepath.Join(dir, "haproxy.cfg")
	return path, os.WriteFile(path, []byte(conf), 0o644)
}

// HAProxyCheck runs `haproxy -c` on a minimal configuration with the given
// curves list: the configuration check before a reload.
func HAProxyCheck(bin string, p *PKI, curves string) (bool, string) {
	dir, _ := os.MkdirTemp(p.Dir, "haproxy-c-")
	conf, err := haproxyConf(dir, p, freePort(), curves)
	if err != nil {
		return false, err.Error()
	}
	out, err := exec.Command(bin, "-c", "-f", conf).CombinedOutput()
	return err == nil, string(out)
}

// HAProxy runs haproxy in the foreground and returns its address.
func HAProxy(ctx context.Context, bin string, p *PKI, curves string) (string, func(), error) {
	dir, _ := os.MkdirTemp(p.Dir, "haproxy-")
	port := freePort()
	conf, err := haproxyConf(dir, p, port, curves)
	if err != nil {
		return "", nil, err
	}
	return start(ctx, exec.CommandContext(ctx, bin, "-db", "-f", conf), "127.0.0.1:"+strconv.Itoa(port), "")
}

// ApacheModules is where Debian and Ubuntu install Apache's modules.
var ApacheModules = "/usr/lib/apache2/modules"

func apacheConf(dir string, p *PKI, port int, groups string) string {
	opt := ""
	if groups != "" {
		opt = "SSLOpenSSLConfCmd Groups " + groups
	}
	conf := fmt.Sprintf(`ServerRoot %[1]s
PidFile %[1]s/apache.pid
LoadModule mpm_event_module %[2]s/mod_mpm_event.so
LoadModule authz_core_module %[2]s/mod_authz_core.so
LoadModule ssl_module %[2]s/mod_ssl.so
LoadModule socache_shmcb_module %[2]s/mod_socache_shmcb.so
ErrorLog %[1]s/error.log
Listen 127.0.0.1:%[3]d
ServerName lab.example.test
<VirtualHost 127.0.0.1:%[3]d>
  SSLEngine on
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  SSLCertificateFile %[4]s
  SSLCertificateKeyFile %[5]s
  %[6]s
</VirtualHost>
`, dir, ApacheModules, port, p.CertFile, p.KeyFile, opt)
	path := filepath.Join(dir, "apache.conf")
	os.WriteFile(path, []byte(conf), 0o644)
	return path
}

// Apache runs apache2 in the foreground (-X) and returns its address. A
// group list OpenSSL rejects fails here, at start: Apache's configuration
// test does not apply SSLOpenSSLConfCmd, so starting is the check.
func Apache(ctx context.Context, bin string, p *PKI, groups string) (string, func(), error) {
	dir, _ := os.MkdirTemp(p.Dir, "apache-")
	os.Chmod(dir, 0o755)
	port := freePort()
	conf := apacheConf(dir, p, port, groups)
	return start(ctx, exec.CommandContext(ctx, bin, "-X", "-f", conf), "127.0.0.1:"+strconv.Itoa(port), filepath.Join(dir, "error.log"))
}

// start runs a server and waits for its port; on failure it returns the
// server's output and the tail of its error log.
func start(ctx context.Context, cmd *exec.Cmd, addr, errorLog string) (string, func(), error) {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		<-done
		el := ""
		if errorLog != "" {
			b, _ := os.ReadFile(errorLog)
			el = string(b)
		}
		return "", nil, fmt.Errorf("%v: %s%s", err, out.String(), el)
	}
	return addr, func() { cmd.Process.Kill(); <-done }, nil
}
