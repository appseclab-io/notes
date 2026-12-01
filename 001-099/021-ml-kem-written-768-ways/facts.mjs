// What the standards say of each parameter set and of each TLS group. The oracle
// checks what a case made against these tables, and the readers use them to name
// a level. Nothing here comes from the scanner or from the cases.

// FIPS 203 (ML-KEM), table 3, and FIPS 204 (ML-DSA), table 2: the NIST security
// category and the sizes in bytes. The object identifiers are the ones NIST
// registered for the sets (2.16.840.1.101.3.4.4 for KEMs, 2.16.840.1.101.3.4.3
// for signatures).
export const SETS = {
  'ml-kem-512': { family: 'ML-KEM', level: '512', category: 1, oid: '2.16.840.1.101.3.4.4.1', publicKey: 800, ciphertext: 768 },
  'ml-kem-768': { family: 'ML-KEM', level: '768', category: 3, oid: '2.16.840.1.101.3.4.4.2', publicKey: 1184, ciphertext: 1088 },
  'ml-kem-1024': { family: 'ML-KEM', level: '1024', category: 5, oid: '2.16.840.1.101.3.4.4.3', publicKey: 1568, ciphertext: 1568 },
  'ml-dsa-44': { family: 'ML-DSA', level: '44', category: 2, oid: '2.16.840.1.101.3.4.3.17', publicKey: 1312, signature: 2420 },
  'ml-dsa-65': { family: 'ML-DSA', level: '65', category: 3, oid: '2.16.840.1.101.3.4.3.18', publicKey: 1952, signature: 3309 },
  'ml-dsa-87': { family: 'ML-DSA', level: '87', category: 5, oid: '2.16.840.1.101.3.4.3.19', publicKey: 2592, signature: 4627 },
};

// The highest level of each family, and the category NIST gives it.
export const HIGHEST = { 'ML-KEM': '1024', 'ML-DSA': '87' };
export const HIGHEST_CATEGORY = 5;

// TLS key exchange groups: the number in the IANA registry of TLS supported
// groups, and the size in bytes of the share the server sends back. For ML-KEM
// that share is the ciphertext; a hybrid adds the public value of its curve
// (32 bytes for X25519, 65 for P-256, 97 for P-384).
export const TLS_GROUPS = {
  X25519MLKEM768: { id: 0x11ec, share: 1088 + 32, level: '768' },
  SecP256r1MLKEM768: { id: 0x11eb, share: 65 + 1088, level: '768' },
  SecP384r1MLKEM1024: { id: 0x11ed, share: 97 + 1568, level: '1024' },
  MLKEM512: { id: 0x0200, share: 768, level: '512' },
  MLKEM768: { id: 0x0201, share: 1088, level: '768' },
  MLKEM1024: { id: 0x0202, share: 1568, level: '1024' },
  X25519: { id: 0x001d, share: 32 },
};
