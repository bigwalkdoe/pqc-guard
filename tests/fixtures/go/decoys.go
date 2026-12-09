package decoys

// rsa.GenerateKey(rand.Reader, 2048)
// rsa.EncryptOAEP(nil, rand.Reader, &rsa.PublicKey{}, nil, nil)
// rsa.SignPKCS1v15(rand.Reader, &rsa.PrivateKey{}, 0, nil)
// ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
// ecdsa.SignASN1(rand.Reader, &ecdsa.PrivateKey{}, nil)
// ecdh.P256().GenerateKey(rand.Reader)
// dsa.GenerateKey(&dsa.PrivateKey{}, dsa.L2048N256)

var raw = `
rsa.GenerateKey(rand.Reader, 2048)
rsa.EncryptOAEP(nil, rand.Reader, &rsa.PublicKey{}, nil, nil)
rsa.SignPKCS1v15(rand.Reader, &rsa.PrivateKey{}, 0, nil)
ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
ecdsa.SignASN1(rand.Reader, &ecdsa.PrivateKey{}, nil)
ecdh.P256().GenerateKey(rand.Reader)
dsa.GenerateKey(&dsa.PrivateKey{}, dsa.L2048N256)
`

var quoted = "rsa.GenerateKey(rand.Reader, 2048)"
var quoted2 = "rsa.EncryptOAEP(nil, rand.Reader, &rsa.PublicKey{}, nil, nil)"
var quoted3 = "rsa.SignPKCS1v15(rand.Reader, &rsa.PrivateKey{}, 0, nil)"
var quoted4 = "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"
var quoted5 = "ecdsa.SignASN1(rand.Reader, &ecdsa.PrivateKey{}, nil)"
var quoted6 = "ecdh.P256().GenerateKey(rand.Reader)"
var quoted7 = "dsa.GenerateKey(&dsa.PrivateKey{}, dsa.L2048N256)"
