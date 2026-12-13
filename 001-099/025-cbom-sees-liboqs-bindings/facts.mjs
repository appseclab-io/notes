// The six parameter sets the lab runs: the sizes liboqs must give for each, the
// category NIST claims for it, and the object identifier a CBOM may carry.
// Copied from the lab-standards base (commit 00b2a77, facts/pqc-sets.json and
// facts/oids.json), which cites:
//   ML-KEM sizes: FIPS 203, Table 3 (page 48); categories: FIPS 203, section 8 (page 49).
//   ML-DSA sizes: FIPS 204, Table 2 (page 26); categories: FIPS 204, section 4 (page 25).
//   Object identifiers: NIST Computer Security Objects Register.
// For ML-KEM, `secretKey` is the decapsulation key of FIPS 203; for ML-DSA, the
// private key of FIPS 204. Every set has its own public key size, so a size names a set.
export const SETS = {
  'ML-KEM-512': { family: 'ML-KEM', op: 'kem', category: 1, publicKey: 800, secretKey: 1632, ciphertext: 768, sharedSecret: 32, oid: '2.16.840.1.101.3.4.4.1' },
  'ML-KEM-768': { family: 'ML-KEM', op: 'kem', category: 3, publicKey: 1184, secretKey: 2400, ciphertext: 1088, sharedSecret: 32, oid: '2.16.840.1.101.3.4.4.2' },
  'ML-KEM-1024': { family: 'ML-KEM', op: 'kem', category: 5, publicKey: 1568, secretKey: 3168, ciphertext: 1568, sharedSecret: 32, oid: '2.16.840.1.101.3.4.4.3' },
  'ML-DSA-44': { family: 'ML-DSA', op: 'sig', category: 2, publicKey: 1312, secretKey: 2560, signature: 2420, oid: '2.16.840.1.101.3.4.3.17' },
  'ML-DSA-65': { family: 'ML-DSA', op: 'sig', category: 3, publicKey: 1952, secretKey: 4032, signature: 3309, oid: '2.16.840.1.101.3.4.3.18' },
  'ML-DSA-87': { family: 'ML-DSA', op: 'sig', category: 5, publicKey: 2592, secretKey: 4896, signature: 4627, oid: '2.16.840.1.101.3.4.3.19' },
};

export const SET_NAMES = Object.keys(SETS);
export const BY_OID = Object.fromEntries(Object.entries(SETS).map(([name, facts]) => [facts.oid, name]));
export const BY_PUBLIC_KEY = Object.fromEntries(Object.entries(SETS).map(([name, facts]) => [facts.publicKey, name]));
