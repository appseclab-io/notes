// The curve an entry of a CBOM names, by the canonical names of manifest.json, from its
// ellipticCurve field (any alias of the CycloneDX cryptography registry,
// cryptography-defs.json, ellipticCurves) or, when the field is empty, from its name.
// The three spellings of P-256 share the OID 1.2.840.10045.3.1.7 in the registry.
export const FIELD = {
  'nist/P-256': 'P-256', 'secg/secp256r1': 'P-256', 'x962/prime256v1': 'P-256',
  'nist/P-384': 'P-384', 'secg/secp384r1': 'P-384', 'x963/ansip384r1': 'P-384',
  'nist/P-521': 'P-521', 'secg/secp521r1': 'P-521', 'x963/ansip521r1': 'P-521',
  'secg/secp256k1': 'secp256k1', 'x963/ansip256k1': 'secp256k1',
  'other/Curve25519': 'X25519', 'other/Curve448': 'X448', 'other/Ed25519': 'Ed25519', 'other/Ed448': 'Ed448',
};

// OIDs written as names (RFC 8410 for the four Edwards and Montgomery curves).
const OID = { '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448' };

export function curveOfName(name = '') {
  if (OID[name]) return OID[name];
  const n = name.toLowerCase();
  if (/x25519|curve25519/.test(n)) return 'X25519';
  if (/x448|curve448/.test(n)) return 'X448';
  if (/ed25519/.test(n)) return 'Ed25519';
  if (/ed448/.test(n)) return 'Ed448';
  if (/secp256k1/.test(n)) return 'secp256k1';
  if (/p-?256|prime256v1|secp256r1/.test(n)) return 'P-256';
  if (/p-?384|secp384r1/.test(n)) return 'P-384';
  if (/p-?521|secp521r1/.test(n)) return 'P-521';
  return null;
}

export function curveOfEntry(entry) {
  const field = entry.cryptoProperties?.algorithmProperties?.ellipticCurve;
  if (field) return FIELD[field] ?? `field ${field}`;
  return curveOfName(entry.name);
}

// An entry of the elliptic-curve kind that names no curve.
export const isEcName = (name = '') => /^(ec|ecdsa|ecdh|id-ecdh|ecpublickey|id-ecpublickey)(-sha\d+)?$/i.test(name);
