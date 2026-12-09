package clean

import (
	"crypto/aes"
	"crypto/sha256"
)

func f(key, data []byte) {
	sum := sha256.Sum256(data)
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	_ = sum
	_ = block
}
