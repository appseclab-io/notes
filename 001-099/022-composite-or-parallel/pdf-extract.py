# Second check for the PDFs, independent of PDFBox: finds each signature's /ByteRange and
# /Contents in the raw file, writes the signed bytes and the CMS to work/, one pair per signature.
#   python3 -I pdf-extract.py files/pdf/X.pdf work/X
import re, sys
pdf = open(sys.argv[1], "rb").read()
n = 0
for m in re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf):
    a, b, c, d = map(int, m.groups())
    hexed = pdf[a + b:c].strip(b"<>")
    cms = bytes.fromhex(hexed.decode())
    # DER length of the outer SEQUENCE, so the zero padding is left out
    L = cms[1]
    size = (2 + L) if L < 0x80 else (2 + (L & 0x7f) + int.from_bytes(cms[2:2 + (L & 0x7f)], "big"))
    n += 1
    open(f"{sys.argv[2]}.{n}.content", "wb").write(pdf[a:a + b] + pdf[c:c + d])
    open(f"{sys.argv[2]}.{n}.p7s", "wb").write(cms[:size])
    print(f"{sys.argv[2]}.{n} covers {b + d} of {len(pdf)} bytes{' (the whole file but its Contents)' if c + d == len(pdf) else ''}")
