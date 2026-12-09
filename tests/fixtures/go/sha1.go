package sha

import "crypto/sha1"

func f(data []byte) []byte {
	sum := sha1.Sum(data)
	return sum[:]
}
