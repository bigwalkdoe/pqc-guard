package vuln

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func f() {
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.EncryptOAEP(nil, rand.Reader, &rsa.PublicKey{}, nil, nil)
	rsa.SignPKCS1v15(rand.Reader, &rsa.PrivateKey{}, 0, nil)
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsa.SignASN1(rand.Reader, &ecdsa.PrivateKey{}, nil)
	ecdh.P256().GenerateKey(rand.Reader)
	ecdh.X25519().GenerateKey(rand.Reader)
	dsa.GenerateKey(&dsa.PrivateKey{}, dsa.L2048N256)
	ed25519.GenerateKey(rand.Reader)
}
