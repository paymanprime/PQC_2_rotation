package lab

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// GoServerSource is a TLS server as a customer might write it: one
// tls.Config literal, served on LAB_PORT with the lab certificate. The Go
// templates edit copies of it (and of its go.mod) the way they edit a
// repository, and the lab builds and runs each version as its own process,
// so the go line, godebug lines, //go:debug directives and GODEBUG all take
// effect as they would in production.
const GoServerSource = `package main

import (
	"crypto/tls"
	"net"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Getenv("LAB_CERT"), os.Getenv("LAB_KEY"))
	if err != nil {
		panic(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.1", os.Getenv("LAB_PORT")), cfg)
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			c.(*tls.Conn).Handshake()
			c.Close()
		}()
	}
}
`

// GoProgram is one version of the server: its files and environment.
type GoProgram struct {
	GoMod string
	Main  string
	Env   []string // extra environment, such as GODEBUG=tlsmlkem=0
}

// BuildGo builds a program with the local toolchain into dir and returns
// the binary's path.
func BuildGo(ctx context.Context, goBin, dir string, prog GoProgram) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte(prog.GoMod), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(prog.Main), 0o644)
	bin := filepath.Join(dir, "server")
	cmd := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %v\n%s", err, out)
	}
	return bin, nil
}

// RunGo starts a built server with the lab certificate and returns its
// address.
func RunGo(ctx context.Context, bin string, p *PKI, env []string) (string, func(), error) {
	port := freePort()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append([]string{"LAB_CERT=" + p.CertFile, "LAB_KEY=" + p.KeyFile, "LAB_PORT=" + strconv.Itoa(port)}, env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return "", nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return addr, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}
