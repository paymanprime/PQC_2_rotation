package svc

import (
	"crypto/tls"
	"testing"
)

func TestP256Only(t *testing.T) {
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}
}
