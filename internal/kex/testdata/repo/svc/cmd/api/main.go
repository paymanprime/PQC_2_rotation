package main

import (
	"crypto/tls"
	"fmt"
)

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func main() { fmt.Println(len(config().CurvePreferences)) }
