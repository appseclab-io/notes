<!-- Posted 7/12/2026 (8/12 UTC) as https://github.com/badkeys/badkeys/issues/69. badkeys issue. Title: -j crashes on ML-KEM and ML-DSA public keys: "Object of type bytes is not JSON serializable" "AI use" section added by edit. -->

badkeys 0.0.23 (pip, Python 3.15.2, macOS arm64). Given an ML-KEM-768 or ML-DSA-65 public key in a PEM file, `badkeys` without `-j` works:

```
$ badkeys -a -w mlkem768.pem
mlkem768 key ok, mlkem768.pem
```

With `-j`, it crashes:

```
$ badkeys -a -w -j mlkem768.pem
...
TypeError: Object of type bytes is not JSON serializable
when serializing dict item 'pub'
```

The same happens for an ML-DSA-65 key. X25519, Ed25519, P-256 and P-384 keys work with `-j`. To reproduce, use any ML-KEM-768 public key, for example `openssl genpkey -algorithm ML-KEM-768 | openssl pkey -pubout > mlkem768.pem`.

It looks like the raw public key, as `bytes`, ends up in the JSON output. Issue 33 was a JSON export problem too, for large RSA keys.


### AI use

The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
