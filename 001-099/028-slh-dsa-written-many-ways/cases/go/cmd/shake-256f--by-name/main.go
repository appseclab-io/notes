package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func main() {
	data := []byte("a release to sign")
	id, err := slhdsa.IDByName("SLH-DSA-SHAKE-256f")
	if err != nil {
		panic(err)
	}
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, id)
	if err != nil {
		panic(err)
	}
	msg := slhdsa.NewMessage(data)
	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, msg, nil)
	if err != nil {
		panic(err)
	}
	ok := slhdsa.Verify(&pub, msg, sig, nil)
	pk, _ := pub.MarshalBinary()
	pure := slhdsa.Verify(&pub, slhdsa.NewMessage(data), sig, nil)
	out, _ := json.Marshal(map[string]any{"name": pub.ID.String(), "public": base64.StdEncoding.EncodeToString(pk), "signature": len(sig), "verified": ok, "pureVerifies": pure})
	fmt.Println(string(out))
}
