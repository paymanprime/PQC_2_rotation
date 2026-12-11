package lib

import "crypto/tls"

var Conf = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
