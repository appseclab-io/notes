# Controls

Not cases. These two files are only scanned, never built or run: they call crypto
APIs a scanner may know (RSA-2048 key generation and SHA-256, in Rust through the
`rsa` and `sha2` crates, in Python through `cryptography` and `hashlib`), so the lab
can tell "the scanner does not read this language" from "the scanner reads it but
does not know liboqs". `controls/rust` has no dependencies on purpose, so cargo can
read it with the network off; its code would not compile.
