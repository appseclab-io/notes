// Lab 023: Go crypto/tls as a TLS 1.3 server and client, default settings.
//
//	go-lab server --port P [--groups g1,g2]
//	go-lab client --port P --count N [--gap-ms D] [--bind IP] [--groups g1,g2] [--resume]
//
// One JSON line per connection on stdout. Connections are served one at a
// time, so the order of the log is the order of the handshakes.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

var groupNames = map[string]tls.CurveID{
	"x25519mlkem768":     tls.X25519MLKEM768,
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"secp384r1":          tls.CurveP384,
	"secp521r1":          tls.CurveP521,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
}

func groups(s string) []tls.CurveID {
	if s == "" {
		return nil // Go's default preference list
	}
	var out []tls.CurveID
	for _, n := range strings.Split(s, ",") {
		g, ok := groupNames[strings.ToLower(n)]
		if !ok {
			fmt.Fprintln(os.Stderr, "unknown group", n)
			os.Exit(2)
		}
		out = append(out, g)
	}
	return out
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func emit(v map[string]any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go-lab server|client [options]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	port := fs.Int("port", 4433, "port")
	count := fs.Int("count", 1, "connections")
	gap := fs.Int("gap-ms", 0, "ms between connection starts")
	bind := fs.String("bind", "127.0.0.1", "source address")
	grp := fs.String("groups", "", "key exchange groups, in order")
	resume := fs.Bool("resume", false, "keep a session cache (PSK resumption)")
	cert := fs.String("cert", "/lab/pki/server.crt", "")
	key := fs.String("key", "/lab/pki/server.key", "")
	ca := fs.String("ca", "/lab/pki/ca.crt", "")
	fs.Parse(os.Args[2:])

	switch os.Args[1] {
	case "server":
		kp, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			panic(err)
		}
		cfg := &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS13, CurvePreferences: groups(*grp)}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(os.Stderr, "ready %d\n", *port)
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			t0 := now()
			tc := tls.Server(c, cfg)
			tc.SetDeadline(time.Now().Add(5 * time.Second))
			herr := tc.Handshake()
			st := tc.ConnectionState()
			rec := map[string]any{"role": "server", "stack": "go", "port": *port, "peer": c.RemoteAddr().String(),
				"t_start": t0, "t_end": now(), "ok": herr == nil, "group": st.CurveID.String(), "resumed": st.DidResume,
				"hrr": st.HelloRetryRequest}
			if herr != nil {
				rec["err"] = herr.Error()
			} else {
				tc.Close()
			}
			c.Close()
			emit(rec)
		}
	case "client":
		pem, err := os.ReadFile(*ca)
		if err != nil {
			panic(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pem)
		cfg := &tls.Config{RootCAs: roots, ServerName: "lab.test", MinVersion: tls.VersionTLS13, CurvePreferences: groups(*grp)}
		if *resume {
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(64)
		}
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(*bind)}, Timeout: 5 * time.Second}
		start := time.Now()
		for i := 0; i < *count; i++ {
			if due := time.Duration(i**gap) * time.Millisecond; due > time.Since(start) {
				time.Sleep(due - time.Since(start))
			}
			t0 := now()
			rec := map[string]any{"role": "client", "stack": "go", "i": i, "src": *bind, "port": *port, "t_start": t0}
			c, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
			if err != nil {
				rec["ok"], rec["err"] = false, err.Error()
				emit(rec)
				continue
			}
			tc := tls.Client(c, cfg)
			tc.SetDeadline(time.Now().Add(5 * time.Second))
			herr := tc.Handshake()
			st := tc.ConnectionState()
			rec["ok"], rec["group"], rec["resumed"], rec["hrr"] = herr == nil, st.CurveID.String(), st.DidResume, st.HelloRetryRequest
			rec["sport"] = c.LocalAddr().(*net.TCPAddr).Port
			if herr != nil {
				rec["err"] = herr.Error()
			} else {
				// Read until the server closes, so session tickets arrive before close.
				tc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				io.Copy(io.Discard, tc)
				tc.Close()
			}
			c.Close()
			rec["t_end"] = now()
			emit(rec)
		}
	}
}
