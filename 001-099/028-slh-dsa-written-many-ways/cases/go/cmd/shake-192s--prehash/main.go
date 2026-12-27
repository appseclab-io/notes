package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
)

func main() {
	data := []byte("a release to sign")
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_192s)
	if err != nil {
		panic(err)
	}
	ph, err := slhdsa.NewPreHashWithXof(xof.SHAKE256)
	if err != nil {
		panic(err)
	}
	_, _ = ph.Write(data)
	msg, err := ph.BuildMessage()
	if err != nil {
		panic(err)
	}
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
