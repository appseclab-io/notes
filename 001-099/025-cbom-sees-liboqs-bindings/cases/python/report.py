"""What the Python programs of lab 031 print: one line of JSON with what liboqs did.

No key is printed: the name liboqs gives the set, the category it claims, the
sizes of what it made, whether the exchange or the signature worked, the version
of the liboqs the program runs on, and the liboqs file the process mapped.
"""

import json

import oqs

MESSAGE = b"a release to sign"
OTHER_MESSAGE = b"another release"


def _loaded_liboqs():
    """The liboqs file this process mapped, from /proc/self/maps."""
    try:
        with open("/proc/self/maps", encoding="utf-8") as maps:
            for line in maps:
                fields = line.split()
                if len(fields) >= 6 and "/liboqs" in fields[5]:
                    return fields[5]
    except OSError:
        return None
    return None


def _line(fields):
    fields["liboqs"] = oqs.oqs_version()
    fields["lib"] = _loaded_liboqs()
    print(json.dumps(fields, separators=(",", ":")))


def kem_line(kem, public_key, secret_key, ciphertext, shared_secret, decapsulated):
    details = kem.details
    _line({"op": "kem", "name": details["name"], "level": details["claimed_nist_level"], "pk": len(public_key), "sk": len(secret_key), "ct": len(ciphertext), "ss": len(shared_secret), "agree": shared_secret == decapsulated})


def sig_line(signer, public_key, secret_key, signature, verified, tampered):
    details = signer.details
    _line({"op": "sig", "name": details["name"], "level": details["claimed_nist_level"], "pk": len(public_key), "sk": len(secret_key), "sig": len(signature), "verified": verified, "tampered": tampered})


def none_line(note=None, enabled=None):
    _line({"op": None, "name": None, "note": note, "enabled": enabled})
