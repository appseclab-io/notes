#!/bin/sh
# What ran: the Ubuntu release and the version of every stack in the image.
. /etc/os-release && echo "$PRETTY_NAME"
for p in openssl gnutls-bin golang-go rustc botan default-jdk-headless erlang-nox libnss3-tools \
         libwolfssl-dev libmbedtls-dev tshark tcpdump python3; do
  dpkg-query -W -f '${Package} ${Version}\n' "$p" 2>/dev/null
done
openssl version
go version
java -version 2>&1 | head -1
erl -noshell -eval 'io:format("Erlang/OTP ~s, ssl ~s~n", [erlang:system_info(otp_release), element(2, application:get_key(ssl, vsn))]), halt().' 2>/dev/null \
  || erl -noshell -eval 'application:load(ssl), {ok, V} = application:get_key(ssl, vsn), io:format("Erlang/OTP ~s, ssl ~s~n", [erlang:system_info(otp_release), V]), halt().'
botan version
grep -A2 '^name = "rustls"$' /lab/stacks/rust/Cargo.lock | sed -n 2p | sed 's/^/rustls /'
grep -A2 '^name = "aws-lc-rs"$' /lab/stacks/rust/Cargo.lock | sed -n 2p | sed 's/^/aws-lc-rs /'
