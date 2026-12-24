// What Go's standard library does with each case of lab 026.
// stdin: the JSON of run-keys.py. argv[1]: the cases folder. stdout: one JSON line per case.
// Keys load with x509.ParsePKIXPublicKey; ML-KEM, which it does not read, with mlkem.NewEncapsulationKey768.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type Case struct {
	ID, Family, Key, Spki, Message string
	Forged                         string `json:"forged_signature"`
}

var reader = "go-" + strings.TrimPrefix(runtime.Version(), "go")

func emit(id string, m map[string]any) {
	m["reader"], m["case"] = reader, id
	b, _ := json.Marshal(m)
	fmt.Println(string(b))
}

func short(err error) string {
	s := strings.SplitN(err.Error(), "\n", 2)[0]
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func main() {
	var priv map[string]struct{ Raw, Pkcs8 string }
	if err := json.NewDecoder(os.Stdin).Decode(&priv); err != nil {
		panic(err)
	}
	files, _ := filepath.Glob(filepath.Join(os.Args[1], "*.json"))
	sort.Strings(files)
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		var c Case
		json.Unmarshal(raw, &c)
		key, _ := hex.DecodeString(c.Key)
		spki, _ := hex.DecodeString(c.Spki)
		msg, _ := hex.DecodeString(c.Message)
		sig, _ := hex.DecodeString(c.Forged)
		if c.Family == "ML-KEM-768" {
			ek, err := mlkem.NewEncapsulationKey768(key)
			if err != nil {
				emit(c.ID, map[string]any{"load": "refused", "error": short(err)})
				continue
			}
			ss, ct := ek.Encapsulate()
			emit(c.ID, map[string]any{"load": "ok", "use": "encaps", "value": hex.EncodeToString(ss), "ciphertext": hex.EncodeToString(ct)})
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			emit(c.ID, map[string]any{"load": "refused", "error": short(err)})
			continue
		}
		switch c.Family {
		case "X25519", "P-256", "P-384":
			der, _ := base64.StdEncoding.DecodeString(priv[c.Family].Pkcs8)
			sk, err := x509.ParsePKCS8PrivateKey(der)
			if err != nil {
				panic(err)
			}
			var esk *ecdh.PrivateKey
			switch k := sk.(type) {
			case *ecdh.PrivateKey:
				esk = k
			case *ecdsa.PrivateKey:
				esk, _ = k.ECDH()
			}
			var epk *ecdh.PublicKey
			switch k := pub.(type) {
			case *ecdh.PublicKey:
				epk = k
			case *ecdsa.PublicKey:
				if epk, err = k.ECDH(); err != nil {
					emit(c.ID, map[string]any{"load": "ok", "use": "secret", "value": nil, "error": short(err)})
					continue
				}
			}
			s, err := esk.ECDH(epk)
			if err != nil {
				emit(c.ID, map[string]any{"load": "ok", "use": "secret", "value": nil, "error": short(err)})
				continue
			}
			emit(c.ID, map[string]any{"load": "ok", "use": "secret", "value": hex.EncodeToString(s)})
		case "Ed25519":
			emit(c.ID, map[string]any{"load": "ok", "use": "verify", "value": ed25519.Verify(pub.(ed25519.PublicKey), msg, sig)})
		case "ML-DSA-65":
			err := mldsa.Verify(pub.(*mldsa.PublicKey), msg, sig, nil)
			emit(c.ID, map[string]any{"load": "ok", "use": "verify", "value": err == nil})
		}
	}
}
