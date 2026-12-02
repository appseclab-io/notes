# Lab 023: every TLS 1.3 stack Ubuntu 26.04 ships, plus the reuse oracle.
# The base is pinned by digest; the packages are what the Ubuntu archive
# served on the day of the build, and run.sh prints their versions.
FROM ubuntu@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates openssl gnutls-bin golang-go rustc cargo botan \
      default-jdk-headless erlang-nox libnss3-tools \
      libwolfssl-dev libmbedtls-dev build-essential cmake pkg-config \
      tshark tcpdump python3 jq iproute2 procps \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab/stacks
COPY stacks/ /lab/stacks/

# rustls: the stack as an application uses it, and the oracle.
RUN cd rust && cargo build --release --locked && cp target/release/lab /usr/local/bin/rustls-lab \
 && rm -rf target ~/.cargo/registry/src
# Go crypto/tls, Java JSSE, wolfSSL and mbedTLS: small server/client programs.
RUN cd go && GOFLAGS=-mod=mod GOCACHE=/tmp/gocache go build -o /usr/local/bin/go-lab . && rm -rf /tmp/gocache
RUN cd java && javac -d /usr/local/lib/java-lab Lab.java
RUN cd c && gcc -O2 -Wall -o /usr/local/bin/wolfssl-lab wolfssl_lab.c -lwolfssl \
 && gcc -O2 -Wall -o /usr/local/bin/mbedtls-lab mbedtls_lab.c -lmbedtls -lmbedx509 -lmbedcrypto

WORKDIR /lab
