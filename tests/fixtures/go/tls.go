package tlsconf

import "crypto/tls"

func f() {
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	_ = cfg
}
