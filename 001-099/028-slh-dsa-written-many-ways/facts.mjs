// What the standards say of each SLH-DSA parameter set, copied from the
// lab-standards base (facts/pqc-sets.json, facts/oids.json, facts/br-abin.json):
// FIPS 205 Table 2 (page 53) for n, the NIST security category and the sizes in
// bytes (the private key is 4n: FIPS 205 gives no table for it); NIST CSOR and
// RFC 9909 for the object identifiers of the pure and the pre-hash (HashSLH-DSA)
// signatures; the ABIN Recomendações Técnicas for the sets it accepts (192 and 256).
// Nothing here comes from a scanner or from the cases.
export const SETS = {
  'slh-dsa-sha2-128s': {"standard": "SLH-DSA-SHA2-128s", "hash": "SHA2", "level": "128", "profile": "s", "category": 1, "n": 16, "oid": "2.16.840.1.101.3.4.3.20", "prehashOid": "2.16.840.1.101.3.4.3.35", "prehashDigest": "sha256", "publicKey": 32, "privateKey": 64, "signature": 7856, "abin": false},
  'slh-dsa-sha2-128f': {"standard": "SLH-DSA-SHA2-128f", "hash": "SHA2", "level": "128", "profile": "f", "category": 1, "n": 16, "oid": "2.16.840.1.101.3.4.3.21", "prehashOid": "2.16.840.1.101.3.4.3.36", "prehashDigest": "sha256", "publicKey": 32, "privateKey": 64, "signature": 17088, "abin": false},
  'slh-dsa-sha2-192s': {"standard": "SLH-DSA-SHA2-192s", "hash": "SHA2", "level": "192", "profile": "s", "category": 3, "n": 24, "oid": "2.16.840.1.101.3.4.3.22", "prehashOid": "2.16.840.1.101.3.4.3.37", "prehashDigest": "sha512", "publicKey": 48, "privateKey": 96, "signature": 16224, "abin": true},
  'slh-dsa-sha2-192f': {"standard": "SLH-DSA-SHA2-192f", "hash": "SHA2", "level": "192", "profile": "f", "category": 3, "n": 24, "oid": "2.16.840.1.101.3.4.3.23", "prehashOid": "2.16.840.1.101.3.4.3.38", "prehashDigest": "sha512", "publicKey": 48, "privateKey": 96, "signature": 35664, "abin": true},
  'slh-dsa-sha2-256s': {"standard": "SLH-DSA-SHA2-256s", "hash": "SHA2", "level": "256", "profile": "s", "category": 5, "n": 32, "oid": "2.16.840.1.101.3.4.3.24", "prehashOid": "2.16.840.1.101.3.4.3.39", "prehashDigest": "sha512", "publicKey": 64, "privateKey": 128, "signature": 29792, "abin": true},
  'slh-dsa-sha2-256f': {"standard": "SLH-DSA-SHA2-256f", "hash": "SHA2", "level": "256", "profile": "f", "category": 5, "n": 32, "oid": "2.16.840.1.101.3.4.3.25", "prehashOid": "2.16.840.1.101.3.4.3.40", "prehashDigest": "sha512", "publicKey": 64, "privateKey": 128, "signature": 49856, "abin": true},
  'slh-dsa-shake-128s': {"standard": "SLH-DSA-SHAKE-128s", "hash": "SHAKE", "level": "128", "profile": "s", "category": 1, "n": 16, "oid": "2.16.840.1.101.3.4.3.26", "prehashOid": "2.16.840.1.101.3.4.3.41", "prehashDigest": "shake128", "publicKey": 32, "privateKey": 64, "signature": 7856, "abin": false},
  'slh-dsa-shake-128f': {"standard": "SLH-DSA-SHAKE-128f", "hash": "SHAKE", "level": "128", "profile": "f", "category": 1, "n": 16, "oid": "2.16.840.1.101.3.4.3.27", "prehashOid": "2.16.840.1.101.3.4.3.42", "prehashDigest": "shake128", "publicKey": 32, "privateKey": 64, "signature": 17088, "abin": false},
  'slh-dsa-shake-192s': {"standard": "SLH-DSA-SHAKE-192s", "hash": "SHAKE", "level": "192", "profile": "s", "category": 3, "n": 24, "oid": "2.16.840.1.101.3.4.3.28", "prehashOid": "2.16.840.1.101.3.4.3.43", "prehashDigest": "shake256", "publicKey": 48, "privateKey": 96, "signature": 16224, "abin": true},
  'slh-dsa-shake-192f': {"standard": "SLH-DSA-SHAKE-192f", "hash": "SHAKE", "level": "192", "profile": "f", "category": 3, "n": 24, "oid": "2.16.840.1.101.3.4.3.29", "prehashOid": "2.16.840.1.101.3.4.3.44", "prehashDigest": "shake256", "publicKey": 48, "privateKey": 96, "signature": 35664, "abin": true},
  'slh-dsa-shake-256s': {"standard": "SLH-DSA-SHAKE-256s", "hash": "SHAKE", "level": "256", "profile": "s", "category": 5, "n": 32, "oid": "2.16.840.1.101.3.4.3.30", "prehashOid": "2.16.840.1.101.3.4.3.45", "prehashDigest": "shake256", "publicKey": 64, "privateKey": 128, "signature": 29792, "abin": true},
  'slh-dsa-shake-256f': {"standard": "SLH-DSA-SHAKE-256f", "hash": "SHAKE", "level": "256", "profile": "f", "category": 5, "n": 32, "oid": "2.16.840.1.101.3.4.3.31", "prehashOid": "2.16.840.1.101.3.4.3.46", "prehashDigest": "shake256", "publicKey": 64, "privateKey": 128, "signature": 49856, "abin": true},
};

export const SET_NAMES = Object.keys(SETS);
export const BY_OID = Object.fromEntries(Object.entries(SETS).flatMap(([set, f]) => [[f.oid, set], [f.prehashOid, set]]));
// The sets the ABIN accepts: categories 3 and 5 only.
export const ABIN_ACCEPTS = SET_NAMES.filter((set) => SETS[set].abin);
