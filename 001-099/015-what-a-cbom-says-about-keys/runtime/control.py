# Control for the trace: two hashes computed by the OpenSSL library that Python
# loads at run time. A traced run keeps no output of the program, so the line can
# also go to a file.
#
# usage: python3 control.py [REPORT_FILE]
import _hashlib
import ssl
import sys

line = "%s md5=%s sha256=%s" % (
    ssl.OPENSSL_VERSION,
    _hashlib.openssl_md5(b"x").hexdigest(),
    _hashlib.openssl_sha256(b"x").hexdigest(),
)
print(line)
if len(sys.argv) > 1:
    with open(sys.argv[1], "w") as out:
        out.write(line + "\n")
