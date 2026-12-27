package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
)

func main() {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	m, err := mldsa.GenerateKey(mldsa.MLDSA65())
	fmt.Println(k != nil, m != nil, err)
}
