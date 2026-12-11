// Package tlsutil is a library: its go line does not set its users' defaults.
package tlsutil

import "crypto/tls"

func Config() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }
